//! Where the connections of a web server that runs on threads wait without a
//! thread: between requests, before the first one, between the messages of a
//! parked session, for the peer to take what one has sent, and while the
//! application waits for something of its own. One thread watches them all
//! through the system's readiness poller (epoll on Linux and Android, kqueue on the BSDs and
//! macOS, `poll` elsewhere) and hands each that has work to the server's
//! [`Threads`], which reuses threads that have just finished.
// Every parked session hangs on this, so it must not end in a panic: docs/lints.md.
#![deny(
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
use super::{bell::Bell, endpoint::Endpoint};
use crate::{
    ListenerEvent, Reported, Streak, WaitsFor,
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
use straumr_base::time::Clock;
use straumr_base::{RankedGuard, Signal, panics::contain};
use straumr_host::Timer;

/// Why a parked connection runs again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeReason {
    /// The system reported socket readiness.
    Ready,
    /// Time to try again, without a readiness report.
    Looked,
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
    /// A probe was interrupted. The application may still wake it before the retry.
    Retry,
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
        self.pump() || matches!(self, Self::Duplex { room: true, .. })
    }
    fn watches(self) -> bool {
        self.input() || self.room()
    }
    fn hears_calls(self) -> bool {
        matches!(self, Self::Called | Self::Retry | Self::Duplex { .. })
    }
    fn notification(self) -> bool {
        matches!(self, Self::Input | Self::Duplex { .. })
    }
    fn pump(self) -> bool {
        matches!(self, Self::Room | Self::Later)
    }
}

/// What arrived while nobody was registered to hear it.
pub(crate) enum Recheck {
    Keep,
    Notify,
    Call,
    Hurry,
    Recall,
    Forget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Generation(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Debt(u64);
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Registration {
    key: crate::ConnectionId,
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

use crate::ConnectionKey;

pub(crate) type Task = Box<dyn FnOnce(WakeReason) + Send>;

pub(crate) use straumr_host::SystemWake;

/// When a parked connection runs again by itself. The first two are of the server's clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Times {
    /// It has something to do in between.
    pub wake: Deadline,
    /// Its time is up. Kept apart, so that a wake that found no thread does
    /// not take this along.
    pub end: Deadline,
    /// By the time of the system: when to look again at what that may not tell of. A clock
    /// that stands still must not keep anybody from it.
    pub look: Option<SystemWake>,
}
impl Times {
    fn next(self) -> Deadline {
        crate::time::first(self.wake, self.end)
    }
    fn after(self, now: Now) -> Self {
        Self {
            wake: if self.wake.passed(now.clock).unwrap_or(true) {
                Deadline::Never
            } else {
                self.wake
            },
            end: if self.end.passed(now.clock).unwrap_or(true) {
                Deadline::Never
            } else {
                self.end
            },
            look: self.look.filter(|at| *at > now.system),
        }
    }
    /// Look at `at` at the latest.
    pub(crate) fn look_at(&mut self, at: SystemWake) {
        self.look = Some(self.look.map_or(at, |old| old.min(at)));
    }
}

/// One look at both times: that of the server's clock, and the system's.
#[derive(Clone, Copy, Debug)]
struct Now {
    clock: straumr_base::time::Reading,
    system: SystemWake,
}
impl Now {
    /// Do not ask the clock with the table locked: it is the application's, and may stop
    /// the server right there, which comes back here to say so.
    fn by(clock: &dyn Clock) -> Self {
        Self {
            clock: straumr_base::time::now(clock),
            // real-time: for what the system does not tell of.
            system: SystemWake::at(Instant::now()),
        }
    }
}

/// Until when the watcher sleeps, by either time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Until {
    clock: Deadline,
    system: Option<SystemWake>,
}

/// Whose time it is. Simultaneous retries keep their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Due {
    Parked(crate::ConnectionId),
    /// The serial number of a job that found no thread.
    Deferred(Debt),
}

/// Zero is the bell on both kernels.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct WatchToken(std::num::NonZeroUsize);
impl WatchToken {
    fn new(value: usize) -> Option<Self> {
        std::num::NonZeroUsize::new(value).map(Self)
    }
}
/// Local watch generations fit both pointer-sized kqueue data and epoll.
/// Only live watches need space.
#[derive(Default)]
struct Watches {
    last: usize,
    live: HashMap<WatchToken, crate::ConnectionId>,
}
impl Watches {
    fn reserve(&mut self, key: crate::ConnectionId, limit: usize) -> io::Result<WatchToken> {
        for _ in 0..=self.live.len() {
            self.last = if self.last == limit { 1 } else { self.last + 1 };
            let token = WatchToken::new(self.last).ok_or(io::ErrorKind::ResourceBusy)?;
            if let std::collections::hash_map::Entry::Vacant(slot) = self.live.entry(token) {
                slot.insert(key);
                return Ok(token);
            }
        }
        Err(io::ErrorKind::ResourceBusy.into())
    }
}
struct Parked {
    token: Option<WatchToken>,
    listener: crate::ListenerId,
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
    parked: HashMap<crate::ConnectionId, Parked>,
    /// The next time of each of the parked and the deferred by the server's clock, and no
    /// others: a session parks again for every message, always with the same one.
    timers: BTreeSet<(Instant, Due)>,
    base: Option<straumr_base::time::TimeBase>,
    /// The same for the system's time.
    looks: BTreeSet<(SystemWake, Due)>,
    /// Those the watcher is to run, on somebody's word. Each is there once for
    /// a registration, which may be gone by now. All words are the same, so
    /// whoever has the mark under that key is meant.
    roused: Vec<crate::ConnectionId>,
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
    refusing: HashMap<crate::ListenerId, HashMap<io::ErrorKind, (Failing, u64)>>,
}
impl Table {
    fn claim(&mut self, key: crate::ConnectionId) -> Option<Parked> {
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
        if let Deadline::At(at) = times.next() {
            let base = *self.base.get_or_insert(at.base());
            if let Some(time) = at.on(base) {
                self.timers.insert((time, due));
            } else {
                // No timer can wake this job on the poller's clock.
                self.stopping = true;
            }
        }
        self.looks.extend(times.look.map(|at| (at, due)));
    }
    fn unlist(&mut self, due: Due, times: Times) {
        if let Deadline::At(at) = times.next()
            && let Some(time) = self.base.and_then(|base| at.on(base))
        {
            self.timers.remove(&(time, due));
        }
        if let Some(at) = times.look {
            self.looks.remove(&(at, due));
        }
    }
    /// The next moment something is due, `cap` at the latest. `system` is the time now.
    fn due(&self, system: SystemWake, cap: Option<SystemWake>) -> Until {
        if self.stopping || !self.roused.is_empty() {
            return Until {
                clock: Deadline::Never,
                system: Some(system),
            };
        }
        let look = self.looks.first().map(|(at, _)| *at);
        Until {
            clock: self
                .timers
                .first()
                .zip(self.base)
                .map_or(Deadline::Never, |((at, _), base)| {
                    Deadline::At(base.reading(*at))
                }),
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
            retry: straumr_base::time::wait_step(retry),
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
        straumr_host::NamedThread::new(straumr_host::ThreadRole::Poll)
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
    pub fn retry_at(&self) -> SystemWake {
        // real-time: it is the system's own.
        SystemWake::after(self.retry)
    }

    /// Wait for what `interest` says of `socket`, for one of `times` or for
    /// a notification. This reads no clock of the application's. Returns a token for this registration, or None after the final run.
    /// Once the poller has [ended](WakeReason::Finished), the task runs right here
    /// instead. So only a thread of the server's may call this.
    pub fn park(
        &self,
        connection: ConnectionKey,
        socket: Endpoint,
        interest: Interest,
        mut times: Times,
        task: Task,
        check: impl FnOnce() -> Recheck,
    ) -> Option<Registration> {
        let ConnectionKey { id: key, listener } = connection;
        let mut table = self.table();
        let closed = table.closed;
        if closed || table.parked.contains_key(&key) {
            drop(table);
            // A panic hook, like the task, may call back into the poller.
            assert!(closed, "parked twice");
            task(WakeReason::Finished);
            return None;
        }
        if interest == Interest::Retry {
            // real-time: the socket cannot tell us when to retry.
            times.look_at(SystemWake::after(crate::tuning::PACE));
        }
        let later = interest == Interest::Later;
        let mut token = None;
        let watching = !later && interest.watches();
        let refused = if watching {
            table
                .watches
                .reserve(key, usize::MAX)
                .and_then(|id| {
                    if let Err(error) = self.sys.add(&socket, id, interest) {
                        table.watches.live.remove(&id);
                        return Err(error);
                    }
                    token = Some(id);
                    Ok(())
                })
                .err()
        } else {
            None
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
            && let straumr_base::time::Timeout::After(step) = socket.room_look()
        {
            times.look_at(
                // real-time: it samples the socket.
                SystemWake::after(step),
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
            times.next() < next.clock
                || times
                    .look
                    .is_some_and(|at| next.system.is_none_or(|next| at < next))
        };
        if table.next.is_some_and(sooner) {
            self.wake_watcher();
        }
        table.parked.insert(key, parked);
        // A later park can end this streak or start the next as soon as
        // the table is free. Queue all local events before that can happen.
        let mut reports = Vec::new();
        if let Some(error) = refused {
            let (streak, total) = table
                .refusing
                .entry(listener)
                .or_default()
                .entry(error.kind())
                .or_default();
            *total = total.saturating_add(1);
            let event = ListenerEvent::PollRegistrationFailed {
                key: connection,
                error: Reported::new(error),
            };
            reports.extend(streak.defer(self.events(), Err(event)));
        } else if watching && let Some(recovered) = table.refusing.remove(&listener) {
            for (kind, (mut streak, failures)) in recovered {
                let from = Streak::Registration {
                    listener,
                    kind,
                    failures,
                };
                reports.extend(streak.defer(self.events(), Ok(from)));
            }
        }
        let _open = (!reports.is_empty()).then(|| self.events().hold());
        drop(table);
        for report in reports {
            report();
        }
        // Recheck outside the table lock. The task can already have parked
        // again, so act only on the registration we just installed.
        let same = |p: &Parked| p.serial == serial;
        match check() {
            Recheck::Keep => (),
            Recheck::Notify => {
                self.call(key, |p| same(p) && p.interest.notification());
            }
            Recheck::Call => self.rouse_if(key, same),
            Recheck::Hurry => {
                self.mark(key, same);
            }
            Recheck::Recall => self.recall(Registration { key, serial }),
            Recheck::Forget => drop(self.take_if(key, |p| same(p) && p.interest.pump())),
        }
        Some(Registration { key, serial })
    }

    /// Before the task runs, which can park the socket again.
    fn unwatch(&self, key: crate::ConnectionId, parked: &Parked) {
        if parked.watched()
            && let Some(token) = parked.token
            && let Err(error) = self.sys.delete(&parked.socket, token, parked.interest)
        {
            self.events().emit(ListenerEvent::PollRemovalFailed {
                key: ConnectionKey {
                    id: key,
                    listener: parked.listener,
                },
                error: Reported::new(watch_error("remove watch", error)),
            });
        }
    }

    /// Claim the only task for this registration, if it is the one meant, while
    /// holding the table lock: another may have the key by now.
    /// Delete after unlocking, before returning it. Only that task can
    /// park the socket again, and it cannot run until the old registration is
    /// deleted. A concurrent notification cannot claim the removed entry.
    fn take_if(
        &self,
        key: crate::ConnectionId,
        meant: impl FnOnce(&Parked) -> bool,
    ) -> Option<Parked> {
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
    pub fn notify(&self, key: crate::ConnectionId) -> bool {
        self.call(key, |parked| parked.interest.notification())
    }

    /// Run this very registration now, if it is still there.
    pub fn recall(&self, Registration { key, serial }: Registration) {
        self.call(key, |parked| parked.serial == serial);
    }

    /// The caller may be a thread of the application's, which is to be left with
    /// no connection that it can neither run nor drop. So the thread for it comes
    /// first, and without one the watcher sees to it. This reads no clock.
    fn call(&self, key: crate::ConnectionId, meant: impl FnOnce(&Parked) -> bool) -> bool {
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
                thread.run(Box::new(move || task(WakeReason::Notified)));
                true
            }
            Err(_) => self.mark(key, same),
        }
    }

    /// Have the watcher run a connection, soon. False if it is not there.
    fn mark(&self, key: crate::ConnectionId, meant: impl FnOnce(&Parked) -> bool) -> bool {
        self.mark_in(&mut self.table(), key, meant)
    }
    fn mark_in(
        &self,
        table: &mut Table,
        key: crate::ConnectionId,
        meant: impl FnOnce(&Parked) -> bool,
    ) -> bool {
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
    pub fn rouse(&self, key: crate::ConnectionId) {
        self.rouse_if(key, |_| true);
    }
    fn rouse_if(&self, key: crate::ConnectionId, same: impl Fn(&Parked) -> bool) {
        let waits =
            |parked: &Parked| same(parked) && parked.interest.hears_calls() && !parked.roused;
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
        thread.run(Box::new(move || task(WakeReason::Notified)));
    }

    /// Have the watcher run whatever is registered under this key, soon. The
    /// caller never holds the task: dropping one can run the application's
    /// code, which may wait for the very thread that asks.
    pub fn hurry(&self, key: crate::ConnectionId) {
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
    pub fn forget(&self, key: crate::ConnectionId) {
        let room = |parked: &Parked| parked.interest.pump();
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
    fn dispatch(&self, parked: Parked, reason: WakeReason, now: Now) {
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
        let cap = failed.then(|| self.retry_at());
        // real-time: for whoever is called for right now.
        let next = table.due(SystemWake::at(Instant::now()), cap);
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
        let pause = self.retry.min(crate::tuning::streaming::POLLER_PAUSE);
        // real-time: it is the clock that has failed.
        let end = Deadline::after(straumr_base::time::Reading::system(), pause);
        loop {
            self.rung.clear();
            // real-time: as above.
            let left = end.left(straumr_base::time::Reading::system()).unwrap_or(
                straumr_base::time::Remaining::For(std::time::Duration::ZERO),
            );
            if left.is_zero() || self.table().done {
                return;
            }
            self.rung.wait(left.capped(straumr_base::time::MAX_WAIT));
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
            jobs.push(Box::new(move || (entry.task)(WakeReason::Finished)));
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
        keys: &mut Vec<WatchToken>,
        waits: &mut Failing,
        panics: &mut Failing,
    ) {
        let waker = Waker::from(Arc::new(Stir(Arc::downgrade(self))));
        let mut timer = Timer::new(
            straumr_host::BlockingClock::require(Arc::clone(clock)),
            waker,
        );
        let mut left = |next: Until| timer.wait(next.clock).left(next.system).unwrap_or_default();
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
    fn run_ready(&self, clock: &dyn Clock, keys: &mut Vec<WatchToken>) {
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
            self.events().emit(ListenerEvent::PollWaitFailed {
                waits_for: WaitsFor::Connections,
                error: Reported::new(error),
            });
        }
    }

    /// A notification may have claimed the registration since the system
    /// returned this key. A new socket watch tolerates spurious readiness,
    /// but an old event must never bypass a retry delay or an application wait.
    fn ready(&self, token: WatchToken, now: Now) {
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
        self.dispatch(parked, WakeReason::Ready, now);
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
                let everybody: Vec<crate::ConnectionId> = table.parked.keys().copied().collect();
                for key in everybody {
                    if let Some(parked) = table.claim(key) {
                        expired.push(((key, parked), WakeReason::Stopping));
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
                let (due, reason) = if let Some(due) = table
                    .base
                    .and_then(|base| now.clock.on(base))
                    .and_then(|at| first(&mut table.timers, at))
                {
                    (due, WakeReason::Expired)
                } else if let Some(due) = first(&mut table.looks, now.system) {
                    (due, WakeReason::Looked)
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
                    expired.push(((key, parked), WakeReason::Notified));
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

struct WatchError {
    operation: &'static str,
    source: io::Error,
}
impl std::fmt::Debug for WatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchError")
            .field("operation", &self.operation)
            .field("source", &straumr_base::Shown::new(&self.source))
            .finish()
    }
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
impl straumr_base::QuotesNobody for WatchError {}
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
