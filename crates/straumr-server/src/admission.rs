use crate::{Admission, time::Deadline};
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

impl Admission {
    /// Check listener settings before binding or serving. Zero time budgets
    /// expire immediately, and zero capacities refuse work. A retry pause
    /// must be positive so a persistent accept error cannot spin the listener.
    pub fn validate(&self) -> std::io::Result<()> {
        if self.accept_retry.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Admission::accept_retry must be positive",
            ));
        }
        Ok(())
    }

    #[cfg(feature = "web")]
    pub(crate) fn validate_listeners(&self, first: usize, count: usize) -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};
        let Some(last) = count.checked_sub(1) else {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "the server needs at least one listener",
            ));
        };
        if first.checked_add(last).is_none() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "Server::listener leaves too few listener numbers",
            ));
        }
        self.validate()
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct AcceptBackoff {
    /// Kept once it is over, until the next successful accept.
    retry: Option<Deadline>,
}

impl AcceptBackoff {
    pub(crate) fn remaining(self, now: Instant) -> Option<Duration> {
        Some(self.retry?.left(now)).filter(|left| !left.is_zero())
    }

    /// Return whether this is the first failure since a successful accept.
    /// The delay is a pause and no timeout, so there is always another try.
    pub(crate) fn fail(&mut self, now: Instant, delay: Duration) -> bool {
        let until = Deadline::after(now, straumr_time::wait_step(delay));
        self.retry.replace(until).is_none()
    }
}

pub(crate) struct AdmissionQueue<T> {
    waiting: VecDeque<(Deadline, T)>,
    capacity: usize,
    timeout: Duration,
    /// How many have ever waited, which numbers them.
    joined: u64,
}

impl<T> AdmissionQueue<T> {
    /// Both budgets count from acceptance, so whichever is shorter ends the
    /// wait, and the oldest waiter is always the next to expire.
    pub(crate) fn new(config: Admission, connection_timeout: Option<Duration>) -> Self {
        let timeout = connection_timeout.map_or(config.admission_timeout, |total| {
            total.min(config.admission_timeout)
        });
        let capacity = if config.max_connections == 0 || timeout.is_zero() {
            0
        } else {
            config.max_pending
        };
        Self {
            waiting: VecDeque::new(),
            capacity,
            timeout,
            joined: 0,
        }
    }

    pub(crate) fn push(&mut self, now: Instant, peer: T) -> Result<(), T> {
        if self.waiting.len() >= self.capacity {
            return Err(peer);
        }
        self.waiting
            .push_back((Deadline::after(now, self.timeout), peer));
        self.joined += 1;
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Time until the oldest waiter expires, zero if it has, for a wait of a
    /// day at most. None if nobody waits or there is no limit.
    pub(crate) fn next_deadline(&self, now: Instant) -> Option<Duration> {
        let end = self.waiting.front()?.0;
        end.step(now)
    }

    /// Releasing a socket and reporting its rejection can take time. Check
    /// the next peer on a fresh clock sample before admitting it or arming
    /// its timer. The returned sample belongs to the new front.
    pub(crate) fn expire(
        &mut self,
        mut clock: impl FnMut() -> Instant,
        mut reject: impl FnMut(T),
    ) -> Instant {
        let mut now = clock();
        while self.waiting.front().is_some_and(|(end, _)| end.passed(now)) {
            let (_, peer) = self.waiting.pop_front().expect("checked the front");
            reject(peer);
            now = clock();
        }
        now
    }

    pub(crate) fn admit(
        &mut self,
        slots_free: usize,
        clock: impl FnMut() -> Instant,
        reject: impl FnMut(T),
    ) -> Option<T> {
        self.expire(clock, reject);
        if slots_free == 0 {
            return None;
        }
        self.waiting.pop_front().map(|(_, peer)| peer)
    }

    /// They leave in the order they came, so their numbers have no gaps.
    pub(crate) fn demand(&self) -> Option<Demand> {
        (!self.waiting.is_empty()).then(|| Demand {
            first: self.joined - self.waiting.len() as u64,
            last: self.joined - 1,
        })
    }

    pub(crate) fn drain(&mut self) -> impl Iterator<Item = T> + '_ {
        self.waiting.drain(..).map(|(_, peer)| peer)
    }
}

/// Whoever waits for a place, by the numbers they got in the queue.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Demand {
    first: u64,
    last: u64,
}

/// What a connection does, as far as giving up its place is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// It waits for a head, or for what comes before the first one, and
    /// another peer may have its place from then on.
    Head(Deadline),
    /// Between two requests since then. Another peer may have its place.
    Idle(Instant),
    /// The application has a request of it or the connection itself, or it is
    /// about to close.
    Busy,
}

struct Place<W> {
    stage: Stage,
    /// It has to go, for good. That made room for everybody in the queue up to
    /// this number, and for nobody who came later: it may take its time.
    evicted: Option<u64>,
    holder: W,
}

/// Who has a place on the server. Whether a connection goes on or makes room
/// is decided here, under one lock, for every driver.
pub(crate) struct Places<W> {
    held: HashMap<u64, Place<W>>,
    /// How long a peer may take for a head before another one is preferred.
    pub grace: Duration,
    /// Somebody waits whom nobody makes room for yet.
    uncovered: bool,
}

impl<W> Default for Places<W> {
    fn default() -> Self {
        Self {
            held: HashMap::new(),
            grace: Duration::MAX,
            uncovered: false,
        }
    }
}

/// What came of a change of stage.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entered {
    /// False if the connection has lost its place, and has to close.
    pub kept: bool,
    /// The accept loop waits for a connection like this one.
    pub wake: bool,
}

impl<W> Places<W> {
    pub fn len(&self) -> usize {
        self.held.len()
    }
    pub fn free(&self, limit: usize) -> usize {
        limit.saturating_sub(self.held.len())
    }
    pub fn holder(&self, id: u64) -> Option<&W> {
        self.held.get(&id).map(|place| &place.holder)
    }
    pub fn holder_mut(&mut self, id: u64) -> Option<&mut W> {
        self.held.get_mut(&id).map(|place| &mut place.holder)
    }
    pub fn holders_mut(&mut self) -> impl Iterator<Item = &mut W> {
        self.held.values_mut().map(|place| &mut place.holder)
    }
    /// The stage of whoever waits for a head from `now` on.
    pub fn head(&self, now: Instant) -> Stage {
        Stage::Head(Deadline::after(now, self.grace))
    }
    /// The time for the first head starts here, any handshake included.
    pub fn admit(&mut self, id: u64, now: Instant, holder: W) {
        let place = Place {
            stage: self.head(now),
            evicted: None,
            holder,
        };
        let before = self.held.insert(id, place);
        debug_assert!(before.is_none());
    }
    pub fn remove(&mut self, id: u64) -> Option<W> {
        self.held.remove(&id).map(|place| place.holder)
    }
    pub fn enter(&mut self, id: u64, stage: Stage) -> Entered {
        let place = self.held.get_mut(&id).filter(|p| p.evicted.is_none());
        let kept = place.is_some();
        if let Some(place) = place {
            place.stage = stage;
        }
        Entered {
            kept,
            wake: kept && self.uncovered && stage != Stage::Busy,
        }
    }
    /// It closes by itself from here on. Whether it had to.
    pub fn close(&mut self, id: u64) -> bool {
        self.held.get_mut(&id).is_some_and(|place| {
            place.stage = Stage::Busy;
            place.evicted.is_some()
        })
    }
    pub fn evicted(&self, id: u64) -> bool {
        self.held.get(&id).is_some_and(|p| p.evicted.is_some())
    }

    /// Have it make room, whatever it does. Whether it is there.
    #[cfg(all(test, feature = "tls"))]
    pub fn evict_now(&mut self, id: u64) -> bool {
        let place = self.held.get_mut(&id);
        place.map(|place| place.evicted = Some(0)).is_some()
    }

    /// Choose who makes room for those that wait: whoever is between two
    /// requests, longest first, and only then a peer that is late with a head.
    /// The other result is when there will be another to choose, if that is
    /// not enough. Ask again then, or when an [`Entered`] says so.
    pub fn evict(
        &mut self,
        demand: Option<Demand>,
        limit: usize,
        now: Instant,
    ) -> (Vec<u64>, Deadline) {
        self.uncovered = false;
        let Some(demand) = demand else {
            return (Vec::new(), Deadline::NEVER);
        };
        // Free places go to the front of the queue. Behind that each mark counts for one
        // peer, and only one that was there when it was made.
        let mut leaving: Vec<_> = self.held.values().filter_map(|p| p.evicted).collect();
        leaving.sort_unstable();
        let mut uncovered = demand.first + self.free(limit) as u64;
        for last in leaving {
            if last >= uncovered {
                uncovered += 1;
            }
        }
        let wanted =
            usize::try_from((demand.last + 1).saturating_sub(uncovered)).unwrap_or(usize::MAX);
        if wanted == 0 {
            return (Vec::new(), Deadline::NEVER);
        }
        let mut next = Deadline::NEVER;
        let mut ready = Vec::new();
        for (&id, place) in &self.held {
            match place.stage {
                _ if place.evicted.is_some() => {}
                Stage::Busy => {}
                // The sample may be older than this, and the peers of that time gone.
                Stage::Idle(since) if since > now => next = next.min(Deadline::at(since)),
                Stage::Idle(since) => ready.push((false, Deadline::at(since), id)),
                Stage::Head(from) if from.passed(now) => ready.push((true, from, id)),
                Stage::Head(from) => next = next.min(from),
            }
        }
        ready.sort_unstable();
        ready.truncate(wanted);
        self.uncovered = ready.len() < wanted;
        let victims: Vec<_> = ready.into_iter().map(|(.., id)| id).collect();
        for id in &victims {
            let place = self.held.get_mut(id).expect("chosen from these");
            place.evicted = Some(demand.last);
        }
        let next = if self.uncovered {
            next
        } else {
            Deadline::NEVER
        };
        (victims, next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::MAX_WAIT;

    #[test]
    fn queue_is_bounded_fifo_and_expires_at_deadline() {
        let now = Instant::now();
        let step = Duration::from_millis(10);
        // The shorter budget counts, whichever it is.
        for (admission, connection) in [(2, None), (2, Some(3)), (3, Some(2))] {
            let config = Admission {
                max_connections: 1,
                max_pending: 2,
                admission_timeout: step * admission,
                ..Admission::default()
            };
            let mut queue = AdmissionQueue::new(config, connection.map(|n| step * n));
            assert_eq!(queue.push(now, 1), Ok(()));
            assert_eq!(queue.push(now + step, 2), Ok(()));
            assert_eq!(queue.push(now + step, 3), Err(3));
            assert_eq!(queue.admit(0, || now, |_| panic!()), None);
            assert_eq!(queue.next_deadline(now + step), Some(step));
            let mut rejected = Vec::new();
            let next = queue.admit(1, || now + step * 2, |peer| rejected.push(peer));
            assert_eq!(rejected, [1]);
            assert_eq!(next, Some(2));
        }
        let mut queue = AdmissionQueue::new(Admission::default(), Some(Duration::ZERO));
        assert_eq!(queue.push(now, 1), Err(1));
    }

    #[test]
    fn admission_never_uses_a_stale_deadline_check_after_rejection() {
        let step = Duration::from_millis(1);
        let mut queue = AdmissionQueue::new(
            Admission {
                admission_timeout: step * 3,
                ..Admission::default()
            },
            None,
        );
        let start = Instant::now();
        for i in 0..3 {
            queue.push(start + step * i, i).unwrap();
        }
        let now = std::cell::Cell::new(start + step * 3);
        let mut rejected = Vec::new();
        let next = queue.admit(
            1,
            || now.get(),
            |peer| {
                rejected.push(peer);
                now.set(start + step * 4);
            },
        );
        assert_eq!(rejected, [0, 1]);
        assert_eq!(next, Some(2));
    }

    #[test]
    fn a_wait_without_a_limit_is_not_timed_but_a_pause_ends() {
        let now = Instant::now();
        let almost = Duration::MAX - Duration::from_nanos(1);
        for (timeout, step) in [(Duration::MAX, None), (almost, Some(MAX_WAIT))] {
            let config = Admission {
                admission_timeout: timeout,
                ..Admission::default()
            };
            let mut queue = AdmissionQueue::new(config, Some(Duration::MAX));
            assert_eq!(queue.push(now, 1), Ok(()));
            assert_eq!(queue.next_deadline(now), step);
            queue.expire(|| now + MAX_WAIT * 9, |_| panic!("expired early"));
        }
        let mut backoff = AcceptBackoff::default();
        assert!(backoff.fail(now, Duration::MAX));
        assert_eq!(backoff.remaining(now), Some(MAX_WAIT));
        assert_eq!(backoff.remaining(now + MAX_WAIT), None);
        assert!(!backoff.fail(now + MAX_WAIT, Duration::ZERO));
    }

    const STEP: Duration = Duration::from_secs(1);

    /// Two seconds of grace, and connections 1 to `n` admitted at `now`.
    fn places(now: Instant, n: u64) -> Places<()> {
        let mut places = Places {
            grace: STEP * 2,
            ..Places::default()
        };
        for id in 1..=n {
            places.admit(id, now, ());
        }
        places
    }
    fn waiting(first: u64, last: u64) -> Option<Demand> {
        Some(Demand { first, last })
    }

    #[test]
    fn whoever_is_idle_goes_first_and_then_who_is_late() {
        let now = Instant::now();
        let mut places = places(now, 5);
        assert!(places.enter(3, Stage::Idle(now + STEP)).kept);
        assert!(places.enter(4, Stage::Idle(now)).kept);
        assert!(places.enter(5, Stage::Busy).kept);
        let limit = 5;
        assert_eq!(places.evict(None, limit, now), (vec![], Deadline::NEVER));
        // Free places come first.
        let covered = places.evict(waiting(0, 1), limit + 2, now);
        assert_eq!(covered, (vec![], Deadline::NEVER));

        // Although the others have been there for longer.
        let late = now + STEP * 3;
        assert_eq!(places.evict(waiting(0, 0), limit, late).0, [4]);
        assert_eq!(places.evict(waiting(0, 2), limit, late).0, [3, 1]);
        assert!(!places.enter(1, Stage::Busy).kept);
        assert!(places.close(1) && places.evicted(1));
        assert!(!places.close(2));
    }

    /// A peer that has just come has its request on the way.
    #[test]
    fn nobody_goes_before_the_grace_is_over() {
        let now = Instant::now();
        let mut places = places(now, 1);
        let from = Deadline::at(now + STEP * 2);
        let none = |places: &mut Places<()>, at| places.evict(waiting(0, 0), 1, at);
        assert_eq!(none(&mut places, now), (vec![], from));
        // Handing it to the application ends that, and it is asked for the next.
        let entered = places.enter(1, Stage::Busy);
        assert_eq!((entered.kept, entered.wake), (true, false));
        let later = now + STEP * 9;
        assert_eq!(none(&mut places, later), (vec![], Deadline::NEVER));
        let entered = places.enter(1, Stage::Idle(later));
        assert_eq!((entered.kept, entered.wake), (true, true));
        // The first byte of the next one: that has a time of its own.
        assert!(places.enter(1, places.head(later)).kept);
        assert_eq!(none(&mut places, later).1, Deadline::at(later + STEP * 2));
        assert_eq!(none(&mut places, later + STEP * 2).0, [1]);

        places.grace = Duration::MAX;
        places.admit(2, now, ());
        let far = now + MAX_WAIT * 99;
        let left = places.evict(waiting(5, 5), 2, far);
        assert_eq!(left, (vec![], Deadline::NEVER));
    }

    /// Who waited at the time that is asked about may be gone by then.
    #[test]
    fn whoever_is_idle_only_later_is_asked_again() {
        let now = Instant::now();
        let mut places = places(now, 1);
        let later = now + STEP;
        assert!(places.enter(1, Stage::Idle(later)).kept);
        let asked = places.evict(waiting(0, 0), 1, now);
        assert_eq!(asked, (vec![], Deadline::at(later)));
        assert_eq!(places.evict(waiting(0, 0), 1, later).0, [1]);
    }

    /// One that never leaves would otherwise count for everybody to come.
    #[test]
    fn an_eviction_covers_those_that_waited_for_it() {
        let now = Instant::now();
        let late = now + STEP * 2;
        let mut places = places(now, 3);
        assert_eq!(places.evict(waiting(0, 1), 3, late).0, [1, 2]);
        assert_eq!(places.evict(waiting(0, 1), 3, late).0, [0; 0]);
        // The first of them had enough. The other still counts on it.
        assert_eq!(places.evict(waiting(1, 1), 3, late).0, [0; 0]);
        assert_eq!(places.evict(waiting(2, 2), 3, late).0, [3]);
        assert_eq!(places.evict(waiting(3, 3), 3, late).0, [0; 0]);
        assert_eq!(places.remove(1), Some(()));
        assert_eq!((places.len(), places.free(3)), (2, 1));
    }

    /// Two were told to go for two peers. One of those got another place, and
    /// a third has come since: it is not covered by the mark that is left over.
    #[test]
    fn a_mark_that_is_left_over_covers_nobody_new() {
        let now = Instant::now();
        let late = now + STEP * 2;
        let mut places = places(now, 4);
        assert_eq!(places.evict(waiting(0, 1), 4, late).0, [1, 2]);
        assert!(places.enter(3, Stage::Busy).kept);
        assert!(places.enter(4, Stage::Busy).kept);
        assert_eq!(places.evict(waiting(1, 2), 4, late).0, [0; 0]);
        // So the accept loop is told as soon as somebody could go.
        assert!(places.enter(4, Stage::Idle(late)).wake);
        assert_eq!(places.evict(waiting(1, 2), 4, late).0, [4]);
        assert_eq!(places.evict(waiting(1, 2), 4, late).0, [0; 0]);
    }

    #[test]
    fn the_queue_numbers_whoever_waits() {
        let now = Instant::now();
        let mut queue = AdmissionQueue::new(Admission::default(), None);
        assert!(queue.demand().is_none());
        for i in 0..3 {
            queue.push(now, i).unwrap();
        }
        assert_eq!(queue.admit(1, || now, |_| panic!()), Some(0));
        let demand = queue.demand().unwrap();
        assert_eq!((demand.first, demand.last), (1, 2));
    }
}
