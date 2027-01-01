//! Admission policy. A route is the unit of contention. All its callers
//! have one position, whether waiting for the dial or any free stream.
//! A stamp names a connection independently of the runtime's clock.
use std::{collections::BTreeMap, time::Duration};
use straumr_base::time::{Deadline, Reading};

mod order;
pub(crate) use order::{Sequence, Stamp};
mod driver;
pub(crate) mod slots;
pub(crate) use driver::{Calls, Claim, Permit, Permits, Waiter, Waiting};

use crate::ClientConnection;
use straumr_base::ids::ConnectionId;

/// Client-wide part of admission. Queue positions belong to dials, including
/// those driven by a helper. Each must be backed by an irreversible departure.
/// The driver supplies opaque connection and wake handles.
struct Budget<H, W> {
    held: BTreeMap<ConnectionId, Option<H>>,
    queue: std::collections::VecDeque<(ConnectionId, W)>,
}

impl<H, W> Default for Budget<H, W> {
    fn default() -> Self {
        Self {
            held: BTreeMap::new(),
            queue: Default::default(),
        }
    }
}
impl<H, W: Default> Budget<H, W> {
    fn claim(
        &mut self,
        max: usize,
        leaving: impl Fn(&H) -> bool,
        next: impl FnOnce() -> ClientConnection,
    ) -> Option<ClientConnection> {
        let free = self.held.len() < max;
        if !free {
            self.held
                .values()
                .flatten()
                .filter(|h| leaving(h))
                .nth(self.queue.len())?;
        }
        let connection = next();
        if free {
            self.held.insert(connection.id, None);
        } else {
            self.queue.push_back((connection.id, W::default()));
        }
        Some(connection)
    }

    fn release(&mut self, id: ConnectionId) -> (Option<H>, Option<W>) {
        let Some(served) = self.held.remove(&id) else {
            let at = self.queue.iter().position(|(own, _)| *own == id);
            return (
                None,
                at.and_then(|at| self.queue.remove(at))
                    .map(|(_, wait)| wait),
            );
        };
        let next = self.queue.pop_front().map(|(id, wait)| {
            self.held.insert(id, None);
            wait
        });
        (served, next)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WaiterId(u64);

#[derive(Clone, Copy, Default)]
enum Presence {
    #[default]
    Present,
    Called(Deadline),
    Absent,
}
impl Presence {
    /// Only work that is ready can be abandoned. The first observer
    /// starts the clock. Further observers cannot extend it.
    fn check(&mut self, now: Reading, turn: Duration) -> Option<Deadline> {
        let end = match *self {
            Self::Present => Deadline::after(now, turn),
            Self::Called(end) => end,
            Self::Absent => return None,
        };
        if end.passed(now).unwrap_or(true) {
            *self = Self::Absent;
            None
        } else {
            *self = Self::Called(end);
            Some(end)
        }
    }
}
/// The network as the connector tells of it, at some moment. A connector that says nothing of
/// changes has one network for good.
#[derive(Clone, Default)]
pub(crate) struct Network(Option<crate::RouteEpoch>);
impl Network {
    pub(crate) fn of(changes: Option<crate::RouteWatch<'_>>) -> Self {
        Self(changes.map(crate::RouteWatch::epoch))
    }
    /// As it is by now, by the same changes.
    fn renewed(&self) -> Self {
        Self(self.0.as_ref().map(crate::RouteEpoch::renewed))
    }
    /// Whether what began on this one began on no earlier network than `other`. Nothing is known
    /// of two that go by different changes, so neither covers the other.
    fn covers(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(own), Some(other)) => own.covers(other),
            (None, None) => true,
            _ => false,
        }
    }
}

struct Caller {
    after: Option<Stamp>,
    /// When it came. It never goes by a dial that began on an earlier one.
    network: Network,
    presence: Presence,
    offer: Option<Stamp>,
    /// Its place went to somebody else, or with the connection. Whoever has the turn
    /// can still wait for this one to take it.
    lost: bool,
    failed: bool,
    /// There was no room for its dial beside what this route has under way. It looks again after
    /// the next of the [endings](Scheduler::endings).
    held: bool,
    /// How many of those there had been when it last decided to dial, if there were more to come.
    endings: Option<u64>,
}
impl Caller {
    fn available(&self) -> bool {
        !self.failed && !matches!(self.presence, Presence::Absent)
    }
}
/// Who decides what to do next. That is over with the decision to dial, or else with the
/// connection that was taken over.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Turn {
    #[default]
    Free,
    Offered(WaiterId),
    Working(WaiterId),
}
impl Turn {
    fn owner(self) -> Option<WaiterId> {
        match self {
            Self::Free => None,
            Self::Offered(id) | Self::Working(id) => Some(id),
        }
    }
}
/// From when it is decided until its caller has left, with the connection in the pool or the
/// room given back.
struct Dial {
    owner: WaiterId,
    /// Read before the connector began.
    network: Network,
    /// It has failed for whoever went by it. It only stands for room that is about to be free.
    over: bool,
}
/// The callers of a route, and what it has under way. A caller uses any connection, also one that
/// is only kept for whoever comes first. It waits for a dial, and shares the failure of that, only
/// if the dial began on no earlier network than the caller did. So there are several dials at a
/// time after a change, and one otherwise.
#[derive(Default)]
struct Scheduler {
    last: u64,
    callers: BTreeMap<WaiterId, Caller>,
    turn: Turn,
    fallback: Option<(WaiterId, Stamp)>,
    /// In the order in which they were decided.
    dials: Vec<Dial>,
    /// Transports that nobody polled for when they were finished, and until when each is kept.
    kept: BTreeMap<Stamp, Deadline>,
    /// Of transports that nobody takes over. There is room for no dial before they are done.
    teardowns: usize,
    /// Counts the dials and the teardowns that have given their room back.
    endings: u64,
}
enum Duty {
    Wake(Option<WaiterId>),
    /// Until then, and for every dial under way.
    Wait(Deadline),
    Clear(Stamp),
    Over,
}
/// What is to be done for those who stay.
struct Left {
    offered: bool,
    /// Nobody is left for the transports that are kept.
    clears: bool,
    next: Option<WaiterId>,
}
impl Scheduler {
    fn arrive(&mut self, after: Option<Stamp>, network: Network) -> Option<WaiterId> {
        self.last = self.last.checked_add(1)?;
        let id = WaiterId(self.last);
        self.callers.insert(
            id,
            Caller {
                after,
                network,
                presence: Presence::Present,
                offer: None,
                lost: false,
                failed: false,
                held: false,
                endings: None,
            },
        );
        Some(id)
    }
    fn occupied(&self) -> bool {
        self.callers.values().any(|c| !c.failed)
    }
    fn owns(dials: &[Dial], id: WaiterId) -> bool {
        dials.iter().any(|dial| dial.owner == id)
    }
    /// The dial that this caller goes by: the newest under way that is not from before it.
    fn covering(&self, caller: &Caller) -> Option<&Dial> {
        let mut newest = self.dials.iter().rev();
        newest.find(|dial| !dial.over && dial.network.covers(&caller.network))
    }
    /// A connection is good for everybody on the route, whatever the network was. Its time can be
    /// over without anybody having looked. Then it is taken down by whoever comes for it, who
    /// goes on like somebody who has just come.
    fn can_collect(&self, caller: &Caller) -> bool {
        self.kept
            .keys()
            .any(|opened| opened.newer_than(caller.after))
    }
    fn can_go_on(&self, caller: &Caller) -> bool {
        self.can_collect(caller) || !caller.held && self.covering(caller).is_none()
    }
    /// The first who can take a connection over, and only then the first who can dial.
    fn pass(&mut self) -> Option<WaiterId> {
        let first = |fits: &dyn Fn(&Caller) -> bool| {
            self.callers
                .iter()
                .find(|(id, c)| c.available() && !Self::owns(&self.dials, **id) && fits(c))
                .map(|(&id, _)| id)
        };
        let next = if self.teardowns > 0 {
            None
        } else {
            first(&|c| self.can_collect(c)).or_else(|| first(&|c| self.can_go_on(c)))
        };
        self.turn = next.map_or(Turn::Free, Turn::Offered);
        next
    }
    fn claim(&mut self, id: WaiterId) -> bool {
        let caller = &self.callers[&id];
        let ready = self.teardowns == 0
            && !caller.failed
            && !Self::owns(&self.dials, id)
            && self.can_go_on(caller);
        if ready && (self.turn == Turn::Free || self.turn.owner() == Some(id)) {
            self.turn = Turn::Working(id);
            return true;
        }
        debug_assert!(self.turn.owner() != Some(id), "a turn that is of no use");
        false
    }
    fn polled(&mut self, id: WaiterId) {
        self.callers.get_mut(&id).unwrap().presence = Presence::Present;
    }
    /// The one that decided to dial does so, and the turn goes to whoever does not go by that.
    fn dial(&mut self, id: WaiterId) -> Option<WaiterId> {
        // The runtime can have gone meanwhile, and everybody with it.
        let caller = &self.callers[&id];
        self.dials.push(Dial {
            owner: id,
            network: caller.network.renewed(),
            over: caller.failed,
        });
        self.polled(id);
        self.pass_on(id)
    }
    /// From this one, or from nobody. Otherwise it stays where it is.
    fn pass_on(&mut self, id: WaiterId) -> Option<WaiterId> {
        match self.turn.owner() {
            Some(owner) if owner != id => Some(owner),
            _ => self.pass(),
        }
    }
    /// Whether this route has nothing under way whose end could make room.
    fn quiet(&self) -> bool {
        self.dials.is_empty() && self.kept.is_empty() && self.teardowns == 0
    }
    /// There was no room for the dial that it had decided on. False if nothing of this route was in
    /// the way then. Otherwise it goes on waiting, and passes the turn on unless something has
    /// ended since that decision. It can have missed offers meanwhile, so it has to look for a place
    /// again in any case.
    fn hold(&mut self, id: WaiterId) -> bool {
        let caller = self.callers.get_mut(&id).unwrap();
        let Some(seen) = caller.endings.take() else {
            return false;
        };
        caller.presence = Presence::Present;
        if !caller.failed && self.endings == seen {
            caller.held = true;
            self.pass_on(id);
        }
        true
    }
    /// Room has been given back.
    fn ended(&mut self) {
        self.endings += 1;
        for caller in self.callers.values_mut() {
            caller.held = false;
        }
    }
    /// The teardown is done.
    fn cleared(&mut self) -> Option<WaiterId> {
        self.teardowns -= 1;
        self.ended();
        if self.turn == Turn::Free {
            self.pass()
        } else {
            None
        }
    }
    fn help(&mut self, id: WaiterId, now: Reading, turn: Duration) -> Option<Deadline> {
        self.callers.get_mut(&id)?.presence.check(now, turn)
    }
    fn finish(&mut self, id: WaiterId, number: Stamp, end: Deadline) -> bool {
        let live = self.dials.iter().any(|d| d.owner == id && !d.over);
        if live {
            self.kept.insert(number, end);
        }
        live
    }
    fn fallback(&mut self, opened: Stamp) {
        self.fallback = Some((WaiterId(self.last), opened));
    }
    fn resign(&mut self, id: WaiterId) -> bool {
        let caller = self.callers.get_mut(&id).unwrap();
        if caller.offer.is_some() {
            return false;
        }
        caller.presence = Presence::Absent;
        true
    }
    /// The dial of `owner` has failed for all who go by it. Whoever has the turn waits for nothing,
    /// and the connection that somebody can take over is worth more than the failure.
    fn fail(&mut self, owner: WaiterId) -> Vec<WaiterId> {
        let live = |dial: &Dial| dial.owner == owner && !dial.over;
        let told: Vec<_> = self
            .callers
            .iter()
            .filter(|(id, c)| {
                !c.failed
                    && self.turn.owner() != Some(**id)
                    && !Self::owns(&self.dials, **id)
                    && self.covering(c).is_some_and(live)
                    && !self.can_collect(c)
            })
            .map(|(&id, _)| id)
            .collect();
        for id in &told {
            let caller = self.callers.get_mut(id).unwrap();
            caller.failed = true;
            caller.offer = None;
        }
        if let Some(dial) = self.dials.iter_mut().find(|dial| live(dial)) {
            dial.over = true;
        }
        told
    }
    /// Nothing here goes on any more. What was kept is one teardown.
    fn fail_all(&mut self) -> Vec<WaiterId> {
        self.kept.clear();
        self.teardowns += 1;
        self.turn = Turn::Free;
        for dial in &mut self.dials {
            dial.over = true;
        }
        self.callers
            .iter_mut()
            .filter_map(|(&id, c)| {
                c.offer = None;
                (!std::mem::replace(&mut c.failed, true)).then_some(id)
            })
            .collect()
    }
    fn trim(&mut self, opened: Stamp, free: usize) -> usize {
        let mut held = 0;
        for caller in self
            .callers
            .values_mut()
            .filter(|c| c.offer == Some(opened))
        {
            if held < free {
                held += 1;
            } else {
                caller.offer = None;
                caller.lost = true;
            }
        }
        held
    }
    fn align(&mut self, opened: Stamp, free: usize) -> Vec<WaiterId> {
        let mut remaining = free - self.trim(opened, free);
        let mut wake = Vec::new();
        for (&id, c) in &mut self.callers {
            if remaining == 0 {
                break;
            }
            if c.available()
                && c.offer.is_none()
                && opened.newer_than(c.after)
                && !Self::owns(&self.dials, id)
            {
                c.offer = Some(opened);
                wake.push(id);
                remaining -= 1;
            }
        }
        wake
    }
    /// After an offer that came to nothing: whose turn it is, which that offer held up.
    fn held_up(&mut self, id: WaiterId) -> Option<WaiterId> {
        let lost = std::mem::take(&mut self.callers.get_mut(&id)?.lost);
        match self.turn {
            Turn::Offered(owner) if lost && owner != id => Some(owner),
            _ => None,
        }
    }
    fn take(&mut self, opened: Stamp, free: usize, own: Option<WaiterId>) -> bool {
        let others = self
            .callers
            .iter()
            .filter(|(id, c)| Some(**id) != own && c.offer == Some(opened))
            .count();
        if others >= free {
            return false;
        }
        if let Some(id) = own {
            self.withdraw(id, opened);
        }
        true
    }
    fn withdraw(&mut self, id: WaiterId, opened: Stamp) {
        if let Some(c) = self.callers.get_mut(&id)
            && c.offer == Some(opened)
        {
            c.offer = None;
        }
    }
    fn lapse(
        &mut self,
        opened: Stamp,
        free: usize,
        now: Reading,
        turn: Duration,
    ) -> (Vec<WaiterId>, Deadline) {
        let mut next = Deadline::Never;
        for c in self
            .callers
            .values_mut()
            .filter(|c| c.offer == Some(opened))
        {
            if let Some(end) = c.presence.check(now, turn) {
                next = next.earlier(end).expect("one route clock");
            } else {
                c.offer = None;
            }
        }
        let wake = self.align(opened, free);
        for id in &wake {
            if let Some(end) = self.callers.get_mut(id).unwrap().presence.check(now, turn) {
                next = next.earlier(end).expect("one route clock");
            }
        }
        (wake, next)
    }
    fn duty(&mut self, now: Reading, turn: Duration) -> Duty {
        // Whoever works on a decision passes the turn on, and that calls for this again.
        let mut end = Deadline::Never;
        if !matches!(self.turn, Turn::Working(_)) {
            for (&opened, &kept) in &self.kept {
                if kept.passed(now).unwrap_or(true) {
                    self.turn = Turn::Free;
                    self.clear(opened);
                    return Duty::Clear(opened);
                }
                end = end.earlier(kept).unwrap_or(Deadline::At(now));
            }
        }
        if self.kept.is_empty()
            && !self.callers.iter().any(|(&id, c)| {
                Some(id) != self.turn.owner() && c.available() && !Self::owns(&self.dials, id)
            })
        {
            return Duty::Over;
        }
        if let Turn::Offered(id) = self.turn {
            let c = self.callers.get_mut(&id).unwrap();
            let Some(offer) = c.presence.check(now, turn) else {
                c.offer = None;
                return Duty::Wake(self.pass());
            };
            end = end.earlier(offer).unwrap_or(Deadline::At(now));
        }
        Duty::Wait(end)
    }
    fn clear(&mut self, opened: Stamp) {
        self.kept.remove(&opened);
        self.teardowns += 1;
    }
}

/// A failed search for a stream. The caller may have received an offer
/// during the search. Only a decision to dial removes it from contention.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    Search,
    Wait,
    /// As `Wait`, and the turn has gone to somebody who has a use for it.
    Yield(WaiterId),
    Blocked(Deadline),
    Dial,
    Independent,
    Collect(Stamp),
    Discard(Stamp),
    Failed,
}
impl Scheduler {
    fn decide(
        &mut self,
        id: WaiterId,
        fallback: bool,
        hidden: bool,
        now: Reading,
        turn: Duration,
    ) -> Admission {
        let caller = &self.callers[&id];
        if caller.failed {
            return Admission::Failed;
        }
        if caller.offer.is_some() {
            return Admission::Search;
        }
        let after = caller.after;
        if fallback
            || self
                .fallback
                .is_some_and(|(last, opened)| id <= last && opened.newer_than(after))
        {
            self.resign(id);
            return Admission::Independent;
        }
        if !self.claim(id) {
            return Admission::Wait;
        }
        if let Some(kept) = self.collect(id, now) {
            return kept;
        }
        if hidden {
            let mut next = Deadline::Never;
            let mut any = false;
            for c in self
                .callers
                .values_mut()
                .filter(|c| c.offer.is_some_and(|stamp| stamp.newer_than(after)))
            {
                any = true;
                let Some(end) = c.presence.check(now, turn) else {
                    c.offer = None;
                    return Admission::Search;
                };
                next = end.earlier(next).expect("one route clock");
            }
            // The offer was just withdrawn. Look again for the free place.
            if !any {
                return Admission::Search;
            }
            self.turn = Turn::Offered(id);
            return Admission::Blocked(next);
        }
        self.resign(id);
        // In one step with the decision: whatever ends from now on can have made room.
        let endings = (!self.quiet()).then_some(self.endings);
        self.callers.get_mut(&id).unwrap().endings = endings;
        Admission::Dial
    }
    /// What whoever has the turn does about the transports that are kept. It takes the oldest that
    /// it can use, since a newer one may be all that another can. One that is no longer good, or
    /// that nobody here can use, only takes up the room of a dial.
    fn collect(&mut self, id: WaiterId, now: Reading) -> Option<Admission> {
        let late = |end: &Deadline| end.passed(now).unwrap_or(true);
        let after = self.callers[&id].after;
        let usable = |(opened, end): &(&Stamp, &Deadline)| opened.newer_than(after) && !late(end);
        if let Some((&opened, _)) = self.kept.iter().find(usable) {
            self.kept.remove(&opened);
            self.resign(id);
            return Some(Admission::Collect(opened));
        }
        let expired = self.kept.iter().find(|(_, end)| late(end));
        let (&opened, _) = expired.or_else(|| self.kept.iter().next())?;
        if expired.is_none() {
            let other = self.callers.iter().find(|(other, c)| {
                **other != id
                    && c.available()
                    && !Self::owns(&self.dials, **other)
                    && self.can_collect(c)
            });
            if let Some((&other, _)) = other {
                self.turn = Turn::Offered(other);
                return Some(Admission::Yield(other));
            }
        }
        self.turn = Turn::Free;
        self.clear(opened);
        Some(Admission::Discard(opened))
    }
    fn leave(&mut self, id: WaiterId) -> Left {
        let offered = self.callers.remove(&id).unwrap().offer.is_some();
        let dials = self.dials.len();
        self.dials.retain(|dial| dial.owner != id);
        if self.dials.len() < dials {
            self.ended();
        }
        let clears = !self.kept.is_empty()
            && !self
                .callers
                .iter()
                .any(|(&id, c)| !c.failed && !Self::owns(&self.dials, id));
        if clears {
            self.turn = Turn::Free;
            self.kept.clear();
            self.teardowns += 1;
        }
        Left {
            offered,
            clears,
            next: self.pass_on(id),
        }
    }
}

/// The wire may be idle while a reader holds the response. Only a
/// connection with no readers needs an idle permit. A checkout checks
/// the same deadlines as the pump, even if the timer has not run yet.
#[derive(Default)]
pub(crate) struct Idle {
    room: Option<Permits>,
    permit: Option<Permit>,
    wire: Option<Deadline>,
    excess: Option<Deadline>,
}
impl Idle {
    pub(crate) fn join(&mut self, room: Permits) {
        self.room = Some(room);
    }
    pub(crate) fn leave(&mut self) {
        self.permit = None;
        self.wire = None;
        self.excess = None;
    }
    pub(crate) fn excess(&mut self, unused: bool) -> bool {
        if !unused {
            return false;
        }
        let Some(room) = &self.room else { return false };
        if self.permit.is_none() {
            self.permit = room.try_take();
        }
        self.permit.is_none()
    }
    pub(crate) fn needs_timer(&mut self, unused: bool) -> bool {
        if !self.excess(unused) {
            self.excess = None;
            return false;
        }
        self.excess.is_none()
    }
    pub(crate) fn expired(
        &mut self,
        now: Reading,
        unused: bool,
    ) -> Option<crate::session::Retirement> {
        let passed = |end: Deadline| end.passed(now).unwrap_or(true);
        if self.wire.is_some_and(passed) {
            return Some(crate::session::Retirement::IdleTimeout);
        }
        if self.excess.is_some_and(passed) {
            if self.excess(unused) {
                return Some(crate::session::Retirement::IdleLimit);
            }
            self.excess = None;
        }
        None
    }
    pub(crate) fn arm(
        &mut self,
        now: Reading,
        timeout: impl Into<straumr_base::time::Timeout>,
        unused: bool,
    ) -> Deadline {
        let end = *self
            .wire
            .get_or_insert_with(|| Deadline::after(now, timeout));
        if self.needs_timer(unused) {
            self.excess = Some(Deadline::after(now, crate::tuning::pool::EXCESS_TIME));
        }
        self.excess
            .map_or(end, |other| end.earlier(other).expect("one session clock"))
    }
}
/// Only a dial that can serve several callers is worth waiting for.
/// Once the last HTTP/1 fallback leaves the route we can try sharing again.
pub(crate) fn shares(
    preferred: crate::HttpProtocol,
    live: impl Iterator<Item = crate::HttpProtocol>,
) -> bool {
    preferred != crate::HttpProtocol::Http1 && !fell_back(live)
}
pub(crate) fn fell_back(mut live: impl Iterator<Item = crate::HttpProtocol>) -> bool {
    live.any(|p| p == crate::HttpProtocol::Http1)
}

/// Decide which entry to remove before admitting one more. All observations
/// come from the same locked inventory. A dial already counts against its host.
pub(crate) fn admit_origin<T>(
    known: bool,
    count: usize,
    max: usize,
    candidates: impl Iterator<Item = (T, Stamp, bool)>,
) -> Result<Option<T>, crate::PoolLimit> {
    if known || count < max {
        return Ok(None);
    }
    candidates
        .filter(|(_, _, eligible)| *eligible)
        .min_by_key(|(_, stamp, _)| *stamp)
        .map(|(id, _, _)| Some(id))
        .ok_or(crate::PoolLimit::Origins)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Eviction {
    Busy,
    Eligible,
    Excess,
}

pub(crate) fn admit_host<T>(
    count: usize,
    max: usize,
    candidates: impl Iterator<Item = (T, Eviction)>,
) -> Result<Option<T>, crate::PoolLimit> {
    if count < max {
        return Ok(None);
    }
    victim(candidates)
        .map(Some)
        .ok_or(crate::PoolLimit::ConnectionsPerHost)
}

pub(crate) fn at_capacity<T>(
    candidates: impl Iterator<Item = (T, Eviction)>,
) -> Result<T, crate::PoolLimit> {
    victim(candidates).ok_or(crate::PoolLimit::Connections)
}

/// Prefer a connection whose idle permit is missing. An ordinary idle
/// connection remains eligible if every other one is busy.
fn victim<T>(candidates: impl Iterator<Item = (T, Eviction)>) -> Option<T> {
    let mut spare = None;
    for (id, state) in candidates {
        match state {
            Eviction::Excess => return Some(id),
            Eviction::Eligible if spare.is_none() => spare = Some(id),
            Eviction::Eligible | Eviction::Busy => {}
        }
    }
    spare
}

#[cfg(test)]
mod tests {
    use super::*;
    const TURN: Duration = Duration::from_millis(1);

    impl Scheduler {
        fn come(&mut self) -> WaiterId {
            self.arrive(None, Network::default()).unwrap()
        }
    }

    #[test]
    fn one_deadline_for_a_stream_and_a_turn_in_either_order() {
        let start = Reading::system();
        for pump_first in [false, true] {
            let mut s = Scheduler::default();
            let opened = Sequence::default().issue();
            let [first, second] = [(); 2].map(|()| s.come());
            assert_eq!(s.pass(), Some(first));
            assert_eq!(s.align(opened, 1), [first]);
            let pump = |s: &mut Scheduler, now| s.lapse(opened, 1, now, TURN).1;
            let attendant = |s: &mut Scheduler, now| match s.duty(now, TURN) {
                Duty::Wait(end) => end,
                _ => panic!(),
            };
            let end = Deadline::after(start, TURN);
            if pump_first {
                assert_eq!(pump(&mut s, start), end);
                assert_eq!(attendant(&mut s, start + TURN / 2), end);
            } else {
                assert_eq!(attendant(&mut s, start), end);
                assert_eq!(pump(&mut s, start + TURN / 2), end);
            }
            let late = start + TURN;
            assert!(matches!(s.duty(late,TURN),Duty::Wake(Some(id)) if id==second));
            assert_eq!(s.align(opened, 1), [second]);
            assert_eq!(s.decide(second, false, true, late, TURN), Admission::Search);
            assert!(s.take(opened, 1, Some(second)));
            s.polled(first);
            assert_eq!(s.leave(second).next, Some(first));
        }
    }

    #[test]
    fn only_the_owner_can_leave_a_dial_for_another_caller() {
        let now = Reading::system();
        let mut s = Scheduler::default();
        let opened = Sequence::default().issue();
        let owner = s.come();
        let other = s.come();
        assert_eq!(s.decide(owner, false, false, now, TURN), Admission::Dial);
        assert_eq!(s.dial(owner), None);
        assert_eq!(s.help(owner, now, TURN), Some(Deadline::after(now, TURN)));
        assert_eq!(s.help(owner, now + TURN, TURN), None);
        s.polled(owner);
        assert_eq!(
            s.help(owner, now + TURN, TURN),
            Some(Deadline::after(now + TURN, TURN))
        );
        assert!(!s.finish(other, opened, Deadline::Never));
        assert!(s.finish(owner, opened, Deadline::Never));
        assert_eq!(s.leave(owner).next, Some(other));
        assert_eq!(
            s.decide(other, false, false, now + TURN, TURN),
            Admission::Collect(opened)
        );
        assert!(s.kept.is_empty());
    }

    #[test]
    fn failure_only_applies_to_the_current_callers() {
        let mut s = Scheduler::default();
        let now = Reading::system();
        let a = s.come();
        let b = s.come();
        assert_eq!(s.decide(a, false, false, now, TURN), Admission::Dial);
        assert_eq!(s.dial(a), None);
        assert_eq!(s.decide(b, false, false, now, TURN), Admission::Wait);
        assert_eq!(s.fail(a), [b], "the other knows");
        let c = s.come();
        assert_eq!(s.decide(c, false, false, now, TURN), Admission::Dial);
        assert_eq!(s.decide(b, false, false, now, TURN), Admission::Failed);
        s.leave(a);
        s.leave(b);
        assert_eq!(s.turn.owner(), Some(c));
    }

    /// Callers that come and dial on one network after the other.
    struct Networks {
        plan: Scheduler,
        changes: straumr_dial::RouteChanges,
        now: Reading,
    }
    impl Networks {
        fn new() -> Self {
            Self {
                plan: Scheduler::default(),
                changes: straumr_dial::RouteChanges::new(),
                now: Reading::system(),
            }
        }
        fn come(&mut self, after: Option<Stamp>) -> WaiterId {
            let network = Network::of(Some(self.changes.watch()));
            self.plan.arrive(after, network).unwrap()
        }
        fn decide(&mut self, id: WaiterId) -> Admission {
            self.plan.polled(id);
            self.plan.decide(id, false, false, self.now, TURN)
        }
        fn dials(&mut self) -> WaiterId {
            let id = self.come(None);
            assert_eq!(self.decide(id), Admission::Dial);
            self.plan.dial(id);
            id
        }
    }

    #[test]
    fn a_caller_goes_by_the_newest_dial_that_is_not_from_before_it() {
        for newer_first in [false, true] {
            let mut n = Networks::new();
            let old = n.dials();
            let early = n.come(None);
            n.changes.advance();
            let new = n.dials();
            let late = n.come(None);
            if newer_first {
                // The older one may take for ever, and is of no interest to the late one.
                assert_eq!(n.plan.fail(new), [early, late]);
                assert!(n.plan.fail(old).is_empty());
            } else {
                assert!(n.plan.fail(old).is_empty());
                assert_eq!(n.decide(early), Admission::Wait);
                assert_eq!(n.plan.fail(new), [early, late]);
            }
        }
    }

    /// Nothing is known of how the networks of two connectors relate.
    #[test]
    fn a_dial_by_other_changes_is_not_shared() {
        let mut n = Networks::new();
        let first = n.dials();
        n.changes = straumr_dial::RouteChanges::new();
        let second = n.dials();
        assert!(n.plan.fail(first).is_empty() && n.plan.fail(second).is_empty());
        let none = n.plan.come();
        assert_eq!(n.decide(none), Admission::Dial);
    }

    /// The one that came before a change dials after it, and is good for those who come then.
    #[test]
    fn a_dial_is_of_the_network_on_which_it_begins() {
        let mut n = Networks::new();
        let first = n.dials();
        let second = n.come(None);
        n.changes.advance();
        assert_eq!(n.plan.leave(first).next, Some(second));
        assert_eq!(n.decide(second), Admission::Dial);
        n.plan.dial(second);
        let third = n.come(None);
        assert_eq!(n.decide(third), Admission::Wait);
    }

    #[test]
    fn who_has_no_room_looks_again_after_whatever_ends() {
        let mut n = Networks::new();
        let first = n.dials();
        n.changes.advance();
        let second = n.come(None);
        // It ends while the limits are asked.
        assert_eq!(n.decide(second), Admission::Dial);
        n.plan.leave(first);
        assert!(n.plan.hold(second));
        assert_eq!(n.decide(second), Admission::Dial);
        assert!(!n.plan.hold(second), "nothing is left to wait for");
        n.plan.leave(second);

        // The same, but it leaves a connection behind that is of no use to this one.
        let count = Sequence::default();
        let [old, loss] = [(); 2].map(|()| count.issue());
        let first = n.dials();
        n.changes.advance();
        let second = n.come(Some(loss));
        assert_eq!(n.decide(second), Admission::Dial);
        assert!(n.plan.finish(first, old, Deadline::Never));
        n.plan.leave(first);
        assert!(n.plan.hold(second));
        assert_eq!(n.decide(second), Admission::Discard(old));
        assert_eq!(n.plan.cleared(), Some(second));
        n.plan.leave(second);

        // It ends after that, while another one goes on.
        let [one, two, three] = [(); 3].map(|()| {
            n.changes.advance();
            n.dials()
        });
        n.changes.advance();
        let held = n.come(None);
        assert_eq!(n.decide(held), Admission::Dial);
        assert!(n.plan.hold(held));
        assert_eq!(n.decide(held), Admission::Wait);
        // The failure itself gives no room back.
        assert!(n.plan.fail(two).is_empty());
        assert_eq!(n.decide(held), Admission::Wait);
        assert_eq!(n.plan.leave(two).next, Some(held));
        assert_eq!(n.decide(held), Admission::Dial);
        n.plan.leave(one);
        n.plan.leave(three);
    }

    /// Each takes the oldest that it can use, and lets go of none that somebody else can.
    #[test]
    fn what_is_kept_goes_to_whoever_can_use_it() {
        let mut n = Networks::new();
        let count = Sequence::default();
        let first = n.dials();
        let any = n.come(None);
        let [old, loss] = [(); 2].map(|()| count.issue());
        n.changes.advance();
        let second = n.dials();
        let again = n.come(Some(loss));
        assert!(n.plan.finish(first, old, Deadline::Never));
        // Both go by the second dial, which is under way.
        assert_eq!(n.plan.leave(first).next, Some(any));
        assert_eq!(n.decide(again), Admission::Wait);
        // Parked, it is passed over, and is back before the other has decided.
        n.plan.resign(any);
        assert_eq!(n.plan.pass(), None, "the other cannot use it");
        n.plan.leave(second);
        assert_eq!(n.plan.turn.owner(), Some(again));
        n.plan.polled(any);
        assert_eq!(n.decide(again), Admission::Yield(any));
        assert_eq!(n.decide(any), Admission::Collect(old));
        n.plan.leave(any);
        assert_eq!(n.decide(again), Admission::Dial);
        n.plan.dial(again);

        // Alone it has no use for an old one that only takes up room.
        n.changes.advance();
        let last = n.come(Some(count.issue()));
        assert!(n.plan.finish(again, loss, Deadline::Never));
        n.plan.leave(again);
        assert_eq!(n.decide(last), Admission::Discard(loss));
        assert_eq!(n.decide(last), Admission::Wait, "its room is not free yet");
        assert_eq!(n.plan.cleared(), Some(last));
        assert_eq!(n.decide(last), Admission::Dial);
    }

    #[test]
    fn a_failure_is_not_for_who_can_take_a_connection_over() {
        let mut n = Networks::new();
        let count = Sequence::default();
        let first = n.dials();
        n.changes.advance();
        let second = n.dials();
        let [one, two] = [(); 2].map(|()| n.come(None));
        let opened = count.issue();
        assert!(n.plan.finish(first, opened, Deadline::Never));
        n.plan.leave(first);
        assert!(n.plan.fail(second).is_empty());
        assert_eq!(n.decide(one), Admission::Collect(opened));
        assert_eq!(n.decide(two), Admission::Wait);
    }
}
