//! Where the connections of [`super::blocking::Server`] wait without a
//! thread: between requests, before the first one, between the messages of a
//! parked session, for the peer to take what one has sent, and while the
//! application waits for something of its own. One thread watches them all
//! through the system's readiness poller (epoll on Linux and Android, kqueue on the BSDs and
//! macOS, `poll` elsewhere) and hands each that has work to the server's
//! [`Threads`], which reuses threads that have just finished.
use crate::{
    ListenerEvent, Streak, WaitsFor,
    blocking::endpoint::{Bell, Endpoint},
    events::{Failing, Hold, WeakSink},
    locks::{RungLock, TableLock},
    threads::{Job, Owed, Threads},
    time::Deadline,
};
use std::task::{Wake, Waker};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    sync::{Arc, Weak, mpsc},
    time::{Duration, Instant},
};
use straumr_base::{RankedGuard, Signal, panics::contain};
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
struct Signals {
    input: bool,
    room: bool,
    notification: bool,
    calls: bool,
    pump: bool,
    deferred: bool,
}
impl Interest {
    fn signals(self) -> Signals {
        match self {
            Self::Input => Signals {
                input: true,
                room: false,
                notification: true,
                calls: false,
                pump: false,
                deferred: false,
            },
            Self::Room | Self::Later => Signals {
                input: false,
                room: true,
                notification: false,
                calls: false,
                pump: true,
                deferred: self == Self::Later,
            },
            Self::Called => Signals {
                input: false,
                room: false,
                notification: false,
                calls: true,
                pump: false,
                deferred: false,
            },
            Self::Duplex { input, room } => Signals {
                input,
                room,
                notification: true,
                calls: true,
                pump: false,
                deferred: false,
            },
        }
    }
    fn input(self) -> bool {
        self.signals().input
    }
    fn room(self) -> bool {
        self.signals().room
    }
    fn watches(self) -> bool {
        self.input() || self.room()
    }
    fn hears_calls(self) -> bool {
        self.signals().calls
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Generation(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Debt(u64);
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Registration {
    key: u64,
    serial: Generation,
}
#[cfg(test)]
impl Registration {
    fn stale(&self) -> Self {
        Self {
            key: self.key,
            serial: Generation(self.serial.0.wrapping_add(1)),
        }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SystemInstant(pub Instant);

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
    pub look: Option<SystemInstant>,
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
    pub(super) fn look_at(&mut self, at: Option<SystemInstant>) {
        self.look = self.look.into_iter().chain(at).min();
    }
}

/// One look at both times: that of the server's clock, and the system's.
#[derive(Clone, Copy, Debug)]
struct Now {
    clock: Instant,
    system: SystemInstant,
}
impl Now {
    /// Do not ask the clock with the table locked: it is the application's, and may stop
    /// the server right there, which comes back here to say so.
    fn by(clock: &dyn Clock) -> Self {
        Self {
            clock: straumr_time::now(clock),
            // real-time: for what the system does not tell of.
            system: SystemInstant(Instant::now()),
        }
    }
}

/// Until when the watcher sleeps, by either time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Until {
    clock: Deadline,
    system: Option<SystemInstant>,
}

/// Whose time it is. Simultaneous retries keep their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Due {
    Parked(u64),
    /// The serial number of a job that found no thread.
    Deferred(Debt),
}

/// Local watch generations fit both pointer-sized kqueue data and epoll.
/// The largest value is reserved for the bell. Only live watches need space.
#[derive(Default)]
struct Watches {
    next: u64,
    live: HashMap<u64, u64>,
}
impl Watches {
    fn reserve(&mut self, key: u64, bell: u64) -> io::Result<u64> {
        for _ in 0..=self.live.len() {
            let token = self.next;
            self.next = if token + 1 == bell { 0 } else { token + 1 };
            if let std::collections::hash_map::Entry::Vacant(slot) = self.live.entry(token) {
                slot.insert(key);
                return Ok(token);
            }
        }
        Err(io::ErrorKind::ResourceBusy.into())
    }
}
struct Parked {
    token: Option<u64>,
    listener: usize,
    socket: Endpoint,
    interest: Interest,
    serial: Generation,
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
    /// Until it has a thread.
    owed: Owed,
}

#[derive(Default)]
struct Table {
    watches: Watches,
    parked: HashMap<u64, Parked>,
    /// The next time of each of the parked and the deferred by the server's clock, and no
    /// others: a session parks again for every message, always with the same one.
    timers: BTreeSet<(Instant, Due)>,
    /// The same for the system's time.
    looks: BTreeSet<(SystemInstant, Due)>,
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
    backlog: BTreeMap<Debt, Deferred>,
    /// The same, not in there yet: the watcher says when they are tried again.
    refused: Vec<Deferred>,
    /// The watcher is to leave.
    done: bool,
    /// It has taken along whoever was there, and sees to nobody else.
    closed: bool,
    /// One entry per affected listener and OS error kind, independent of connection count.
    refusing: HashMap<usize, HashMap<io::ErrorKind, (Failing, u64)>>,
}
impl Table {
    fn claim(&mut self, key: u64) -> Option<Parked> {
        let parked = self.parked.remove(&key)?;
        if let Some(token) = parked.token {
            self.watches.live.remove(&token);
        }
        self.unlist(Due::Parked(key), parked.times);
        Some(parked)
    }
    fn undefer(&mut self, serial: Debt) -> Option<Deferred> {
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
    fn due(&self, system: SystemInstant, cap: Option<SystemInstant>) -> Until {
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

/// It has nothing of the application's but the connections that are parked, and those are gone
/// from it before its thread is. So a waker may be the last to let go of it, wherever that is
/// called. The clock belongs to the thread.
pub(crate) struct Poller {
    threads: Threads,
    retry: Duration,
    sys: sys::Sys,
    table: TableLock<Table>,
    rung: Rung,
}

/// Wakes the poller's thread from its pause after a failed wait or a panic, as
/// the bell does from the wait. It stays rung too until somebody has seen it. Its lock
/// is the innermost, and is held for nothing else.
#[derive(Default)]
struct Rung(RungLock<bool>, Signal);
impl Rung {
    fn lock(&self) -> RankedGuard<'_, bool> {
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
            // real-time: it is a pause after the system or the clock has failed. A timer rings this too.
            .wait_timeout_while(self.lock(), timeout, |rung| !*rung);
    }
}

/// What a wait of the system's comes to. Without its bell it is a wait that fails, now and from
/// here on, and the pauses between those are what a word to the watcher ends.
fn sound(bell: bool) -> io::Result<()> {
    if bell {
        Ok(())
    } else {
        Err(io::ErrorKind::BrokenPipe.into())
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
            poller.wake_watcher();
        }
    }
}

impl Poller {
    /// Without its thread.
    fn idle(threads: Threads, retry: Duration) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            threads,
            retry: straumr_time::wait_step(retry),
            sys: sys::Sys::new()?,
            table: TableLock::default(),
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
        let poller = Self::idle(threads, retry)?;
        let watching = std::sync::Arc::<_>::clone(&poller);
        let (closed, closing) = mpsc::channel();
        straumr_diagnostics::NamedThread::new(straumr_diagnostics::ThreadRole::Poll)
            .spawn(move || watching.run(clock, closed))?;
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

    fn table(&self) -> RankedGuard<'_, Table> {
        self.table.lock()
    }

    /// Have the poller look at the table again, after a change to it.
    fn wake_watcher(&self) {
        self.rung.ring();
        self.sys.ring();
    }

    /// When the system may have what it has just refused.
    pub fn retry_at(&self) -> Option<SystemInstant> {
        // real-time: it is the system's own.
        Deadline::after(Instant::now(), self.retry)
            .instant()
            .map(SystemInstant)
    }

    /// Wait for what `interest` says of `socket`, for one of `times` or for
    /// a notification. This reads no clock of the application's. Returns a token for this registration, or None after the final run.
    /// Once the poller has [ended](Reason::Finished), the task runs right here
    /// instead. So only a thread of the server's may call this.
    pub fn park(
        &self,
        key: impl Into<Key>,
        socket: Endpoint,
        interest: Interest,
        mut times: Times,
        task: Task,
    ) -> Option<Registration> {
        let Key { id: key, listener } = key.into();
        let mut table = self.table();
        let closed = table.closed;
        if closed || table.parked.contains_key(&key) {
            drop(table);
            // A panic hook, like the task, may call back into the poller.
            assert!(closed, "parked twice");
            task(Reason::Finished);
            return None;
        }
        let later = interest.signals().deferred;
        let mut recovered = None;
        let mut token = None;
        let refused = if later || !interest.watches() {
            None
        } else {
            let refused = table
                .watches
                .reserve(key, usize::MAX as u64)
                .and_then(|id| {
                    if let Err(error) = self.sys.add(&socket, id, interest) {
                        table.watches.live.remove(&id);
                        return Err(error);
                    }
                    token = Some(id);
                    Ok(())
                })
                .err();
            match refused {
                Some(error) => {
                    let (streak, total) = table
                        .refusing
                        .entry(listener)
                        .or_default()
                        .entry(error.kind())
                        .or_default();
                    *total = total.saturating_add(1);
                    Some((error, streak.failed()))
                }
                None => {
                    recovered = table.refusing.remove(&listener);
                    None
                }
            }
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
            times.look_at(
                // real-time: it samples the socket.
                Deadline::after(Instant::now(), step)
                    .instant()
                    .map(SystemInstant),
            );
        }
        table.serial += 1;
        let serial = Generation(table.serial);
        let parked = Parked {
            token,
            listener,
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
            self.wake_watcher();
        }
        table.parked.insert(key, parked);
        // Somebody else may run the connection to its end once the table is free.
        let report = refused.and_then(|(error, first)| first.then_some(error));
        let _open = (report.is_some() || recovered.is_some()).then(|| self.events().hold());
        drop(table);
        for (kind, (mut streak, failures)) in recovered.into_iter().flatten() {
            if let Some(event) = streak.succeeded(Streak::Registration {
                listener,
                kind,
                failures,
            }) {
                self.events().emit(event);
            }
        }
        if let Some(error) = report {
            let event = ListenerEvent::PollRegistrationFailed {
                id: key,
                listener,
                error,
            };
            self.events().emit(event);
        }
        Some(Registration { key, serial })
    }

    /// Before the task runs, which can park the socket again.
    fn unwatch(&self, key: u64, parked: &Parked) {
        if parked.watched()
            && let Some(token) = parked.token
            && let Err(error) = self.sys.delete(&parked.socket, token, parked.interest)
        {
            self.events().emit(ListenerEvent::PollRemovalFailed {
                id: key,
                listener: parked.listener,
                error: watch_error("remove watch", error),
            });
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
        self.call(key, |parked| parked.interest.signals().notification)
    }

    /// Run this very registration now, if it is still there.
    pub fn recall(&self, Registration { key, serial }: Registration) {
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
        self.mark_in(&mut self.table(), key, meant)
    }
    fn mark_in(&self, table: &mut Table, key: u64, meant: impl FnOnce(&Parked) -> bool) -> bool {
        let Some(parked) = table.parked.get_mut(&key) else {
            return false;
        };
        if !meant(parked) {
            return false;
        }
        if !std::mem::replace(&mut parked.roused, true) {
            table.roused.push(key);
            self.stir(table);
        }
        true
    }

    /// Run a connection whose application waits, on a thread that is idle. If there is none the
    /// watcher sees to it, soon. This is what a waker does, so it may be anywhere, under anybody's
    /// lock: it starts no thread, reads no clock of the application's, and neither runs nor drops
    /// anything of the application's.
    pub fn rouse(&self, key: u64) {
        let waits = |parked: &Parked| parked.interest.hears_calls() && !parked.roused;
        let mut table = self.table();
        if !table.parked.get(&key).is_some_and(waits) {
            return;
        }
        // Whoever is left at the end has its last run from the watcher.
        let idle = if table.done {
            None
        } else {
            self.threads.reserve_spare()
        };
        let Some(thread) = idle else {
            self.mark_in(&mut table, key, waits);
            return;
        };
        let Some(parked) = table.claim(key) else {
            return;
        };
        drop(table);
        self.unwatch(key, &parked);
        let Parked { socket, task, .. } = parked;
        // While the connection has its own, or this could be the last, and with it goes what
        // its listener has of the application's.
        drop(socket);
        thread.run(Box::new(move || task(Reason::Notified)));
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
            self.wake_watcher();
        }
    }

    #[cfg(test)]
    pub fn parked(&self) -> usize {
        self.table().parked.len()
    }

    /// Drop what waits for room under this key.
    pub fn forget(&self, key: u64) {
        let room = |parked: &Parked| parked.interest.signals().pump;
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
        self.wake_watcher();
    }

    /// Give a connection a thread of the server's. Only the watcher does it so.
    fn dispatch(&self, parked: Parked, reason: Reason, now: Now) {
        let Parked { times, task, .. } = parked;
        self.attempt(times, Box::new(move || task(reason)), now, None);
    }
    /// The same for a job, with what is ahead of its times at `now`: once an
    /// attempt after it has failed, a time is spent, and only the usual retry is
    /// left.
    fn attempt(&self, times: Times, job: Job, now: Now, owed: Option<Owed>) {
        let left = self.submit_owed(times.after(now), job, owed);
        debug_assert!(left.is_none(), "the watcher itself closes the table");
    }

    /// Hand a job to the threads, or keep it for a retry when no thread
    /// could be started. It comes back if the poller has ended as well. This
    /// reads no clock: one that panics would take the job along.
    #[must_use]
    pub fn submit(&self, times: Times, job: Job) -> Option<Job> {
        self.submit_owed(times, job, None)
    }
    /// The same for one that may be owed a thread already, and stays the one debt that it is.
    fn submit_owed(&self, times: Times, job: Job, owed: Option<Owed>) -> Option<Job> {
        let Err((job, _)) = self.threads.submit(job) else {
            return None;
        };
        let owed = owed.unwrap_or_else(|| self.threads.owe());
        let mut table = self.table();
        if table.closed {
            return Some(job);
        }
        table.refused.push(Deferred { times, job, owed });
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
        for mut deferred in std::mem::take(&mut table.refused) {
            // A time that has passed since is worth a try at once.
            deferred.times.look_at(self.retry_at());
            table.serial += 1;
            let serial = Debt(table.serial);
            table.list(Due::Deferred(serial), deferred.times);
            table.backlog.insert(serial, deferred);
        }
        let cap = if failed { self.retry_at() } else { None };
        // real-time: for whoever is called for right now.
        let next = table.due(SystemInstant(Instant::now()), cap);
        table.next = Some(next);
        Some(next)
    }

    /// The poller's thread. The clock may panic, which is a fault of the
    /// application's. It costs the others a pause, and nobody the watcher.
    fn run(self: &Arc<Self>, clock: Arc<dyn Clock>, closed: mpsc::Sender<()>) {
        // Out here, since a streak goes on whatever has panicked.
        let (mut keys, mut waits) = (Vec::new(), Failing::default());
        let mut panics = Failing::default();
        while !self.table().done {
            let mut returned = false;
            contain(|| {
                self.watch(&clock, &mut keys, &mut waits, &mut panics);
                returned = true;
            });
            if !returned && panics.failed() {
                contain(|| self.events().emit(ListenerEvent::PollPanicked));
            }
            self.pause();
        }
        self.close(closed);
        // Whoever ends the server waits no more, which this may wait for in turn.
        contain(|| drop(clock));
    }

    /// Not to panic again and again. Only the end cuts it short, for a clock may
    /// have rung as well.
    fn pause(&self) {
        let pause = self.retry.min(crate::tuning::web::POLLER_PAUSE);
        // real-time: it is the clock that has failed.
        let end = Deadline::after(Instant::now(), pause);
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
            table.watches.live.clear();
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
        jobs.extend(refused.into_iter().map(|deferred| deferred.job));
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
    fn watch(
        self: &Arc<Self>,
        clock: &Arc<dyn Clock>,
        keys: &mut Vec<u64>,
        waits: &mut Failing,
        panics: &mut Failing,
    ) {
        let waker = Waker::from(Arc::new(Stir(Arc::downgrade(self))));
        let mut timer = Timer::new(
            straumr_time::BlockingClock::independent(Arc::clone(clock)),
            waker,
        );
        let mut left = |next: Until| {
            timer
                .wait(next.clock)
                .left(next.system.map(|at| straumr_time::SystemWake::at(at.0)))
                .unwrap_or_default()
        };
        while let Some(next) = self.plan(false) {
            // Retry the batch left by a panic before asking the system again.
            // In particular, poll reports the same ready sockets on every try,
            // so appending to the batch while the clock fails would grow it without bound.
            if !keys.is_empty() {
                self.run_ready(clock.as_ref(), keys);
                self.progress(panics);
                continue;
            }
            let timeout = left(next);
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
                    // Those that it has found all the same do not wait for the next try. If that
                    // finds nobody, it pauses.
                    if !keys.is_empty() {
                        self.run_ready(clock.as_ref(), keys);
                        continue;
                    }
                    // Even a permanent wait failure must leave this worker serving
                    // deadlines and notifications for already parked connections.
                    // Back off to avoid spinning while readiness is unavailable.
                    let Some(next) = self.plan(true) else {
                        return;
                    };
                    self.rung.wait(left(next));
                }
            }
            self.run_ready(clock.as_ref(), keys);
            self.progress(panics);
        }
    }

    fn progress(&self, panics: &mut Failing) {
        if let Some(event) = panics.succeeded(Streak::Poller) {
            self.events().emit(event);
        }
    }

    /// Run these, and what is due.
    fn run_ready(&self, clock: &dyn Clock, keys: &mut Vec<u64>) {
        // Asked before anybody is claimed. What falls due from here on is
        // found in the next round.
        let now = Now::by(clock);
        for key in keys.drain(..) {
            self.ready(key, now);
        }
        self.run_due(now);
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
    fn ready(&self, token: u64, now: Now) {
        let (key, parked) = {
            let mut table = self.table();
            let Some(&key) = table.watches.live.get(&token) else {
                return;
            };
            if !table.parked.get(&key).is_some_and(Parked::watched) {
                return;
            }
            let Some(parked) = table.claim(key) else {
                return;
            };
            (key, parked)
        };
        self.unwatch(key, &parked);
        self.dispatch(parked, Reason::Ready, now);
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
                    if let Some(parked) = table.claim(key) {
                        expired.push(((key, parked), Reason::Stopping));
                    }
                }
            }
            let mut backlog = Vec::new();
            loop {
                // Off the list here, so that this ends whatever is found for it.
                fn first<T: Copy + Ord>(list: &mut BTreeSet<(T, Due)>, now: T) -> Option<Due> {
                    let entry = list.first().copied().filter(|(at, _)| *at <= now)?;
                    list.remove(&entry);
                    Some(entry.1)
                }
                let (due, reason) = if let Some(due) = first(&mut table.timers, now.clock) {
                    (due, Reason::Expired)
                } else if let Some(due) = first(&mut table.looks, now.system) {
                    (due, Reason::Ready)
                } else {
                    break;
                };
                match due {
                    Due::Parked(key) => {
                        let parked = table.claim(key);
                        debug_assert!(parked.is_some(), "only the parked are listed");
                        expired.extend(parked.map(|parked| ((key, parked), reason)));
                    }
                    Due::Deferred(serial) => {
                        let deferred = table.undefer(serial);
                        debug_assert!(deferred.is_some(), "it is listed as it is deferred");
                        backlog.extend(deferred);
                    }
                }
            }
            for key in std::mem::take(&mut table.roused) {
                if table.parked.get(&key).is_some_and(|parked| parked.roused)
                    && let Some(parked) = table.claim(key)
                {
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
        for Deferred { times, job, owed } in backlog {
            self.attempt(times, job, now, Some(owed));
        }
    }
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

#[derive(Debug)]
struct WatchError {
    operation: &'static str,
    source: io::Error,
}
impl std::fmt::Display for WatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed to {}", sys::NAME, self.operation)
    }
}
impl std::error::Error for WatchError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
fn watch_error(operation: &'static str, source: io::Error) -> io::Error {
    io::Error::new(source.kind(), WatchError { operation, source })
}
#[cfg(any(
    test,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn removed(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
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
mod tests;
