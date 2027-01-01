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
struct Caller {
    after: Option<Stamp>,
    presence: Presence,
    offer: Option<Stamp>,
    /// Its place went to somebody else, or with the connection. Whoever has the turn
    /// can still wait for this one to take it.
    lost: bool,
    failed: bool,
}
impl Caller {
    fn available(&self) -> bool {
        !self.failed && !matches!(self.presence, Presence::Absent)
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Turn {
    #[default]
    Free,
    Offered(WaiterId),
    Working(WaiterId),
    Dialing(WaiterId),
    Clearing,
}
impl Turn {
    fn owner(self) -> Option<WaiterId> {
        match self {
            Self::Free | Self::Clearing => None,
            Self::Offered(id) | Self::Working(id) | Self::Dialing(id) => Some(id),
        }
    }
}
#[derive(Default)]
struct Scheduler {
    last: u64,
    callers: BTreeMap<WaiterId, Caller>,
    turn: Turn,
    fallback: Option<(WaiterId, Stamp)>,
    handover: Option<(Stamp, Deadline)>,
}
enum Duty {
    Wake(Option<WaiterId>),
    Wait(Deadline),
    Dial,
    Clear,
    Over,
}
impl Scheduler {
    fn arrive(&mut self, after: Option<Stamp>) -> Option<WaiterId> {
        self.last = self.last.checked_add(1)?;
        let id = WaiterId(self.last);
        self.callers.insert(
            id,
            Caller {
                after,
                presence: Presence::Present,
                offer: None,
                lost: false,
                failed: false,
            },
        );
        Some(id)
    }
    fn occupied(&self) -> bool {
        self.callers.values().any(|c| !c.failed)
    }
    fn pass(&mut self) -> Option<WaiterId> {
        let next = self
            .callers
            .iter()
            .find(|(_, c)| c.available())
            .map(|(&id, _)| id);
        self.turn = next.map_or(Turn::Free, Turn::Offered);
        next
    }
    fn claim(&mut self, id: WaiterId) -> bool {
        if self.callers[&id].failed {
            return false;
        }
        if self.turn == Turn::Free || self.turn.owner() == Some(id) {
            self.turn = Turn::Working(id);
            true
        } else {
            false
        }
    }
    fn polled(&mut self, id: WaiterId) {
        self.callers.get_mut(&id).unwrap().presence = Presence::Present;
    }
    fn dial(&mut self, id: WaiterId) -> bool {
        if self.turn != Turn::Working(id) {
            return false;
        }
        self.turn = Turn::Dialing(id);
        self.polled(id);
        true
    }
    fn help(&mut self, id: WaiterId, now: Reading, turn: Duration) -> Option<Deadline> {
        self.callers.get_mut(&id)?.presence.check(now, turn)
    }
    fn finish(&mut self, id: WaiterId, number: Stamp, end: Deadline) -> bool {
        if self.turn.owner() != Some(id) {
            return false;
        }
        self.handover = Some((number, end));
        true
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
    fn fail(&mut self) -> Vec<WaiterId> {
        self.handover = None;
        self.turn = Turn::Free;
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
                && self.turn != Turn::Dialing(id)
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
        let kept = self.handover.map(|(_, end)| end);
        if matches!(self.turn, Turn::Free | Turn::Offered(_))
            && kept.is_some_and(|end| end.passed(now).unwrap_or(true))
        {
            self.turn = Turn::Clearing;
            self.handover = None;
            return Duty::Clear;
        }
        if kept.is_none()
            && !self
                .callers
                .iter()
                .any(|(&id, c)| Some(id) != self.turn.owner() && c.available())
        {
            return Duty::Over;
        }
        let end = match self.turn {
            Turn::Offered(id) => {
                let c = self.callers.get_mut(&id).unwrap();
                let Some(end) = c.presence.check(now, turn) else {
                    c.offer = None;
                    return Duty::Wake(self.pass());
                };
                end
            }
            Turn::Dialing(_) => return Duty::Dial,
            _ => Deadline::Never,
        };
        Duty::Wait(kept.map_or(end, |k| k.earlier(end).unwrap_or(Deadline::At(now))))
    }
}

/// A failed search for a stream. The caller may have received an offer
/// during the search. Only a decision to dial removes it from contention.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    Search,
    Wait,
    Blocked(Deadline),
    Dial,
    Independent,
    Collect,
    Discard,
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
        if let Some((opened, end)) = self.handover.take() {
            if !opened.newer_than(after) || end.passed(now).unwrap_or(true) {
                return Admission::Discard;
            }
            self.resign(id);
            return Admission::Collect;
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
        Admission::Dial
    }
    fn leave(&mut self, id: WaiterId) -> (bool, bool, Option<WaiterId>) {
        let offered = self.callers.remove(&id).unwrap().offer.is_some();
        let clear = self.handover.is_some() && !self.occupied();
        let next = if clear {
            self.turn = Turn::Clearing;
            self.handover = None;
            None
        } else if self.turn.owner() == Some(id) {
            self.pass()
        } else {
            self.turn.owner()
        };
        (offered, clear, next)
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
            self.excess = Some(Deadline::after(now, crate::limits::EXCESS_TIME));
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

    #[test]
    fn one_deadline_for_a_stream_and_a_turn_in_either_order() {
        let start = Reading::system();
        for pump_first in [false, true] {
            let mut s = Scheduler::default();
            let opened = Sequence::default().issue();
            let [first, second] = [(); 2].map(|_| s.arrive(None).unwrap());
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
            assert_eq!(s.leave(second).2, Some(first));
        }
    }

    #[test]
    fn only_the_owner_can_leave_a_dial_for_another_caller() {
        let now = Reading::system();
        let mut s = Scheduler::default();
        let opened = Sequence::default().issue();
        let owner = s.arrive(None).unwrap();
        let other = s.arrive(None).unwrap();
        assert_eq!(s.decide(owner, false, false, now, TURN), Admission::Dial);
        assert!(s.dial(owner));
        assert_eq!(s.help(owner, now, TURN), Some(Deadline::after(now, TURN)));
        assert_eq!(s.help(owner, now + TURN, TURN), None);
        s.polled(owner);
        assert_eq!(
            s.help(owner, now + TURN, TURN),
            Some(Deadline::after(now + TURN, TURN))
        );
        assert!(!s.finish(other, opened, Deadline::Never));
        assert!(s.finish(owner, opened, Deadline::Never));
        assert_eq!(s.leave(owner).2, Some(other));
        assert_eq!(
            s.decide(other, false, false, now + TURN, TURN),
            Admission::Collect
        );
        assert!(s.handover.is_none());
    }

    #[test]
    fn failure_only_applies_to_the_current_callers() {
        let mut s = Scheduler::default();
        let now = Reading::system();
        let a = s.arrive(None).unwrap();
        let b = s.arrive(None).unwrap();
        assert_eq!(s.decide(a, false, false, now, TURN), Admission::Dial);
        assert_eq!(s.decide(b, false, false, now, TURN), Admission::Wait);
        assert_eq!(s.fail(), [a, b]);
        let c = s.arrive(None).unwrap();
        assert_eq!(s.decide(c, false, false, now, TURN), Admission::Dial);
        assert_eq!(s.decide(b, false, false, now, TURN), Admission::Failed);
        s.leave(a);
        s.leave(b);
        assert_eq!(s.turn.owner(), Some(c));
    }
}
