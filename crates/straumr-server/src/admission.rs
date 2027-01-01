use crate::{Admission, events::Counts, time::Deadline};
use std::time::Duration;
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Instant,
};

mod door;
mod hall;
#[cfg(all(feature = "tokio", feature = "web"))]
pub(crate) use door::Position;
pub(crate) use door::{AcceptedSocket, Admitted, Arrival, Door, ListenerNumbers, Origin, Step};
pub(crate) use hall::HeadRead;
#[cfg(test)]
pub(crate) use hall::Stop;
pub(crate) use hall::{Before, Change, Drain, Hall, Pending, Reaches, Registry, Seat, Term, Why};
#[cfg(all(feature = "tokio", feature = "web"))]
mod tokio;
#[cfg(all(feature = "tokio", feature = "web"))]
pub(crate) use self::tokio::Tokio;

impl Admission {
    #[cfg(feature = "web")]
    pub(crate) fn validate_listeners(
        &self,
        first: crate::ListenerId,
        count: usize,
    ) -> Result<(), crate::InvalidSetting> {
        ListenerNumbers::check(first, count)
    }
}

/// A host pause always ends, even when the configured duration is MAX.
pub(crate) fn retry_at(now: Instant, pause: crate::NonZeroDuration) -> Instant {
    now + straumr_base::time::wait_step(pause.get())
}

/// Each listener and each poll loop counts its own consecutive refusals.
#[derive(Default)]
pub(crate) struct Retry(Option<straumr_base::time::Backoff>);

impl Retry {
    pub fn pause(&mut self, first: Duration) -> Duration {
        self.0
            .get_or_insert_with(|| {
                let first = straumr_base::time::wait_step(first);
                straumr_base::time::Backoff::new(
                    first,
                    first.max(crate::tuning::RETRY_CEILING),
                    std::num::NonZeroU32::MIN,
                )
            })
            .pause()
    }
}

#[derive(Default)]
pub(crate) struct AcceptBackoff {
    delays: Retry,
    /// Kept once it is over, until the next successful accept.
    /// By the time of the system: it is what has run out of something.
    retry: Option<Instant>,
}

impl AcceptBackoff {
    pub(crate) fn until(&self, now: Instant) -> Option<Instant> {
        self.retry.filter(|until| *until > now)
    }

    /// The delay is a pause and no timeout, so there is always another try.
    pub(crate) fn fail(&mut self, now: Instant, delay: crate::NonZeroDuration) {
        self.retry = Some(now + self.delays.pause(delay.get()));
    }
}

pub(crate) struct AdmissionQueue<T> {
    waiting: VecDeque<(Deadline, T)>,
    capacity: usize,
    timeout: straumr_base::time::Timeout,
    /// How many have ever waited, which numbers them.
    joined: u64,
}

use crate::model::AdmissionRejection;
impl<T> AdmissionQueue<T> {
    /// Both budgets count from acceptance, so whichever is shorter ends the
    /// wait, and the oldest waiter is always the next to expire.
    pub(crate) fn new(config: Admission, connection_timeout: straumr_base::time::Timeout) -> Self {
        let timeout = connection_timeout.min(config.admission_timeout);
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

    /// One that has come at `start` waits from then on, unless that is over by `now`.
    pub(crate) fn push(
        &mut self,
        start: straumr_base::time::Reading,
        now: straumr_base::time::Reading,
        peer: T,
    ) -> Result<(), (T, AdmissionRejection)> {
        let end = Deadline::after(start, self.timeout);
        if self.capacity == 0 {
            return Err((peer, AdmissionRejection::QueueDisabled));
        }
        if self.waiting.len() >= self.capacity {
            return Err((peer, AdmissionRejection::QueueFull));
        }
        if end.passed(now).expect("one server clock") {
            return Err((peer, AdmissionRejection::AlreadyExpired));
        }
        self.waiting.push_back((end, peer));
        self.joined += 1;
        Ok(())
    }

    /// When the oldest waiter expires. Never if nobody waits or there is no limit.
    pub(crate) fn next_deadline(&self) -> Deadline {
        self.waiting
            .front()
            .map_or(Deadline::Never, |(end, _)| *end)
    }

    /// Releasing a socket and reporting its rejection can take time. Check
    /// the next peer on a fresh clock sample before admitting it or arming
    /// its timer. The returned sample belongs to the new front. If one of the
    /// two panics, whoever is still in time stays.
    pub(crate) fn expire(
        &mut self,
        mut clock: impl FnMut() -> straumr_base::time::Reading,
        mut reject: impl FnMut(T),
    ) -> straumr_base::time::Reading {
        let mut now = clock();
        while self
            .waiting
            .front()
            .is_some_and(|(end, _)| end.passed(now).expect("one server clock"))
        {
            let (_, peer) = self.waiting.pop_front().expect("checked the front");
            reject(peer);
            now = clock();
        }
        now
    }

    /// Whoever has waited longest. Have those [expire](Self::expire) first whose time is up.
    pub(crate) fn pop(&mut self) -> Option<T> {
        self.waiting.pop_front().map(|(_, peer)| peer)
    }

    /// They leave in the order they came, so their numbers have no gaps.
    pub(crate) fn demand(&self) -> Option<Demand> {
        (!self.waiting.is_empty()).then(|| Demand {
            first: QueueTicket(self.joined - self.waiting.len() as u64),
            last: QueueTicket(self.joined - 1),
        })
    }
}

/// Whoever waits for a place, by the numbers they got in the queue.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Demand {
    first: QueueTicket,
    last: QueueTicket,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct QueueTicket(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Eviction {
    through: QueueTicket,
}

/// What a connection does, as far as giving up its place is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// It waits for a head, or for what comes before the first one, and
    /// another peer may have its place from then on.
    Head(Deadline),
    /// Between two requests since then. Another peer may have its place.
    Idle(straumr_base::time::Reading),
    /// The application has a request of it or the connection itself, or it is
    /// about to close.
    Busy,
}

use crate::ConnectionKey;

/// Who has a place on the server.
struct Occupant<W> {
    /// The number of its listener.
    listener: crate::ListenerId,
    stage: Stage,
    /// It has to go, for good. That made room for everybody in the queue up to
    /// this number, and for nobody who came later: it may take its time.
    evicted: Option<Eviction>,
    holder: W,
}
impl<W> Occupant<W> {
    /// What [`Connections::idle`](crate::Connections::idle) counts.
    fn is_idle(&self) -> bool {
        matches!(self.stage, Stage::Idle(_)) && self.evicted.is_none()
    }
}

/// Who has a place on the server. Whether a connection goes on or makes room
/// is decided here, under one lock, for every driver.
struct Places<W> {
    /// Whoever adds or takes away one says so to [`recount`](Self::recount).
    held: HashMap<crate::ConnectionId, Occupant<W>>,
    /// How many of them are [idle](Occupant::is_idle).
    idle: usize,
    /// Where the application reads how many there are.
    counts: Arc<Counts>,
    /// How long a peer may take for a head before another one is preferred.
    grace: straumr_base::time::Timeout,
    /// Somebody waits whom nobody makes room for yet.
    uncovered: bool,
}

/// What came of a change of stage.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entered {
    Rejected,
    Kept { wake: bool },
}

#[cfg(test)]
impl Entered {
    fn kept(self) -> bool {
        matches!(self, Self::Kept { .. })
    }
}

/// Prefer the oldest idle peer, then the earliest expired head. The
/// connection number breaks ties within each class.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    Idle(Instant),
    LateHead(Instant),
}

impl<W> Places<W> {
    pub fn new(counts: Arc<Counts>, grace: straumr_base::time::Timeout) -> Self {
        Self {
            held: HashMap::new(),
            idle: 0,
            counts,
            grace,
            uncovered: false,
        }
    }
    /// The one way to change the stage of a place or its mark, if it is there.
    fn change<T>(
        &mut self,
        id: crate::ConnectionId,
        change: impl FnOnce(&mut Occupant<W>) -> T,
    ) -> Option<T> {
        let place = self.held.get_mut(&id)?;
        let was_idle = place.is_idle();
        let done = change(place);
        let is_idle = place.is_idle();
        self.recount(was_idle, is_idle);
        Some(done)
    }
    /// A place has come, changed or gone. One that is not there is not idle.
    fn recount(&mut self, was_idle: bool, is_idle: bool) {
        self.idle = self.idle + usize::from(is_idle) - usize::from(was_idle);
        self.counts.publish(self.held.len(), self.idle);
    }
    pub fn len(&self) -> usize {
        self.held.len()
    }
    pub fn free(&self, limit: usize) -> usize {
        limit.saturating_sub(self.held.len())
    }
    pub fn holder(&self, id: crate::ConnectionId) -> Option<&W> {
        self.held.get(&id).map(|place| &place.holder)
    }
    pub fn holder_mut(&mut self, id: crate::ConnectionId) -> Option<&mut W> {
        self.held.get_mut(&id).map(|place| &mut place.holder)
    }
    fn reading(&self, id: crate::ConnectionId) -> bool {
        self.held.get(&id).is_some_and(|p| p.stage != Stage::Busy)
    }
    fn holders_mut(&mut self) -> impl Iterator<Item = (crate::ConnectionId, bool, &mut W)> {
        self.held
            .iter_mut()
            .map(|(id, place)| (*id, place.stage != Stage::Busy, &mut place.holder))
    }
    /// The stage of whoever waits for a head from `now` on.
    pub fn head(&self, now: straumr_base::time::Reading) -> Stage {
        Stage::Head(Deadline::after(now, self.grace))
    }
    /// The time for the first head starts here, any handshake included.
    pub fn admit(
        &mut self,
        ConnectionKey { id, listener }: ConnectionKey,
        now: straumr_base::time::Reading,
        holder: W,
    ) {
        let place = Occupant {
            listener,
            stage: self.head(now),
            evicted: None,
            holder,
        };
        let before = self.held.insert(id, place);
        debug_assert!(before.is_none());
        self.recount(false, false);
    }
    pub fn remove(&mut self, id: crate::ConnectionId) -> Option<W> {
        let place = self.held.remove(&id)?;
        self.recount(place.is_idle(), false);
        Some(place.holder)
    }
    pub fn enter(&mut self, id: crate::ConnectionId, stage: Stage) -> Entered {
        let entered = self.change(id, |place| {
            let kept = place.evicted.is_none();
            if kept {
                place.stage = stage;
            }
            kept
        });
        if entered == Some(true) {
            Entered::Kept {
                wake: self.uncovered && stage != Stage::Busy,
            }
        } else {
            Entered::Rejected
        }
    }
    /// It closes by itself from here on. Whether it had to.
    pub fn close(&mut self, id: crate::ConnectionId) -> bool {
        let evicted = self.change(id, |place| {
            place.stage = Stage::Busy;
            place.evicted.is_some()
        });
        evicted.unwrap_or(false)
    }
    pub fn evicted(&self, id: crate::ConnectionId) -> bool {
        self.held.get(&id).is_some_and(|p| p.evicted.is_some())
    }

    /// Have it make room, whatever it does. Whether it is there.
    #[cfg(all(test, feature = "tls"))]
    pub fn evict_now(&mut self, id: crate::ConnectionId) -> bool {
        self.change(id, |place| {
            place.evicted = Some(Eviction {
                through: QueueTicket(0),
            });
        })
        .is_some()
    }

    /// Choose who makes room for those that wait: whoever is between two
    /// requests, longest first, and only then a peer that is late with a head.
    /// The other result is when there will be another to choose, if that is
    /// not enough. Ask again then, or when an [`Entered`] says so.
    ///
    /// An eviction never counts for a peer that came after it was decided. Nobody
    /// here knows when that place will be free, so whoever came later would wait for
    /// a connection that is slow to leave while another one could go. To hand a mark
    /// on, for some time or a number of times, only makes that rarer.
    ///
    /// The price is that more can go than were needed in the end, for connections do
    /// not leave in the order they were told to, and peers give up. If all places
    /// were taken and nobody closes by itself, evictions less admissions are the free
    /// places and those of whoever is still leaving. Once everybody who waited has a
    /// place that is at most all but one, for which a queue of two is enough. None of
    /// it is lost: those places are for the next to come, for whom nobody has to go.
    pub fn evict(
        &mut self,
        demand: Option<Demand>,
        limit: usize,
        now: straumr_base::time::Reading,
    ) -> (Vec<ConnectionKey>, Deadline) {
        self.uncovered = false;
        let Some(demand) = demand else {
            return (Vec::new(), Deadline::Never);
        };
        // Free places go to the front of the queue. Behind that each mark counts for one
        // peer, and only one that was there when it was made.
        let mut leaving: Vec<_> = self.held.values().filter_map(|p| p.evicted).collect();
        leaving.sort_unstable();
        let mut uncovered = demand.first.0.saturating_add(self.free(limit) as u64);
        for last in leaving {
            if last.through.0 >= uncovered {
                uncovered += 1;
            }
        }
        let wanted =
            usize::try_from((demand.last.0 + 1).saturating_sub(uncovered)).unwrap_or(usize::MAX);
        if wanted == 0 {
            return (Vec::new(), Deadline::Never);
        }
        let mut next = Deadline::Never;
        let mut ready = Vec::new();
        for (&id, place) in &self.held {
            match place.stage {
                _ if place.evicted.is_some() => {}
                Stage::Busy => {}
                // The sample may be older than this, and the peers of that time gone.
                Stage::Idle(since) if since > now => {
                    next = next
                        .earlier(Deadline::At(since))
                        .expect("one admission clock");
                }
                Stage::Idle(since) => ready.push((
                    Priority::Idle(since.on(now.base()).expect("one admission clock")),
                    id,
                )),
                Stage::Head(from) if from.passed(now).expect("one server clock") => ready.push((
                    Priority::LateHead(
                        from.expect("expired")
                            .on(now.base())
                            .expect("one admission clock"),
                    ),
                    id,
                )),
                Stage::Head(from) => next = next.earlier(from).expect("one connection clock"),
            }
        }
        ready.sort_unstable();
        ready.truncate(wanted);
        self.uncovered = ready.len() < wanted;
        let mut victims = Vec::with_capacity(ready.len());
        for (_, id) in ready {
            let listener = self.change(id, |place| {
                place.evicted = Some(Eviction {
                    through: demand.last,
                });
                place.listener
            });
            let listener = listener.expect("chosen from these");
            victims.push(ConnectionKey { id, listener });
        }
        let next = if self.uncovered {
            next
        } else {
            Deadline::Never
        };
        (victims, next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::MAX_WAIT;

    fn admit<T>(
        queue: &mut AdmissionQueue<T>,
        clock: impl FnMut() -> straumr_base::time::Reading,
        reject: impl FnMut(T),
    ) -> Option<T> {
        queue.expire(clock, reject);
        queue.pop()
    }

    #[test]
    fn queue_is_bounded_fifo_and_expires_at_deadline() {
        let now = straumr_base::time::Reading::system();
        let step = Duration::from_millis(10);
        // The shorter budget counts, whichever it is.
        for (admission, connection) in [
            (2, straumr_base::time::Timeout::Off),
            (2, straumr_base::time::Timeout::After(step * 3)),
            (3, straumr_base::time::Timeout::After(step * 2)),
        ] {
            let config = Admission {
                max_connections: 1,
                max_pending: 2,
                admission_timeout: straumr_base::time::Timeout::After(step * admission),
                ..Admission::default()
            };
            let mut queue = AdmissionQueue::new(config, connection);
            assert_eq!(queue.push(now, now, 1), Ok(()));
            assert_eq!(queue.push(now + step, now + step, 2), Ok(()));
            assert_eq!(
                queue.push(now + step, now + step, 3),
                Err((3, AdmissionRejection::QueueFull))
            );
            assert_eq!(queue.expire(|| now, |_| panic!()), now);
            assert_eq!(queue.next_deadline(), Deadline::At(now + step * 2));
            let mut rejected = Vec::new();
            let next = admit(&mut queue, || now + step * 2, |peer| rejected.push(peer));
            assert_eq!(rejected, [1]);
            assert_eq!(next, Some(2));
            // There is room, and one that was told of too late has no time left.
            assert_eq!(
                queue.push(now, now + step * 2, 4),
                Err((4, AdmissionRejection::AlreadyExpired))
            );
        }
        let mut queue = AdmissionQueue::new(
            Admission::default(),
            straumr_base::time::Timeout::After(Duration::ZERO),
        );
        assert_eq!(
            queue.push(now, now, 1),
            Err((1, AdmissionRejection::QueueDisabled))
        );
    }

    #[test]
    fn admission_never_uses_a_stale_deadline_check_after_rejection() {
        let step = Duration::from_millis(1);
        let mut queue = AdmissionQueue::new(
            Admission {
                admission_timeout: straumr_base::time::Timeout::After(step * 3),
                ..Admission::default()
            },
            straumr_base::time::Timeout::Off,
        );
        let start = straumr_base::time::Reading::system();
        for i in 0..3 {
            queue.push(start + step * i, start + step * i, i).unwrap();
        }
        let now = std::cell::Cell::new(start + step * 3);
        let mut rejected = Vec::new();
        let next = admit(
            &mut queue,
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
    fn listener_and_worker_pauses_are_independent() {
        let now = Instant::now();
        let config = Admission {
            accept_retry: crate::NonZeroDuration::new(STEP).unwrap(),
            ..Admission::default()
        };
        let retries = crate::blocking::HostRetries {
            listener_poll_retry: crate::NonZeroDuration::new(STEP * 2).unwrap(),
            worker_retry: crate::NonZeroDuration::new(STEP * 3).unwrap(),
        };
        let mut first = AcceptBackoff::default();
        let second = AcceptBackoff::default();
        first.fail(now, config.accept_retry);
        assert_eq!(first.until(now), Some(now + STEP));
        assert_eq!(second.until(now), None);
        assert_eq!(retry_at(now, retries.listener_poll_retry), now + STEP * 2);
        assert_eq!(retry_at(now, retries.worker_retry), now + STEP * 3);
    }

    #[test]
    fn a_wait_without_a_limit_is_not_timed_but_a_pause_ends() {
        let now = straumr_base::time::Reading::system();
        let almost = Duration::MAX - Duration::from_nanos(1);
        for (timeout, ends) in [
            (straumr_base::time::Timeout::Off, false),
            (straumr_base::time::Timeout::After(almost), true),
        ] {
            let config = Admission {
                admission_timeout: timeout,
                ..Admission::default()
            };
            let mut queue = AdmissionQueue::new(config, straumr_base::time::Timeout::Off);
            assert_eq!(queue.push(now, now, 1), Ok(()));
            assert_eq!(queue.next_deadline() != Deadline::Never, ends);
            queue.expire(|| now + MAX_WAIT * 9, |_| panic!("expired early"));
        }
        let mut backoff = AcceptBackoff::default();
        let now = Instant::now();
        backoff.fail(now, crate::NonZeroDuration::new(Duration::MAX).unwrap());
        assert_eq!(backoff.until(now), Some(now + MAX_WAIT));
        assert_eq!(backoff.until(now + MAX_WAIT), None);
    }

    const STEP: Duration = Duration::from_secs(1);

    /// Two seconds of grace, and connections 1 to `n` admitted at `now`.
    fn places(now: straumr_base::time::Reading, n: u64) -> Places<()> {
        let grace = straumr_base::time::Timeout::After(STEP * 2);
        let mut places = Places::new(Arc::default(), grace);
        for id in 1..=n {
            places.admit(crate::test_key(id, 0), now, ());
        }
        places
    }
    /// Who has to go, by number.
    fn evict(
        places: &mut Places<()>,
        demand: Option<Demand>,
        limit: usize,
        now: straumr_base::time::Reading,
    ) -> (Vec<crate::ConnectionId>, Deadline) {
        let (victims, next) = places.evict(demand, limit, now);
        (victims.into_iter().map(|victim| victim.id).collect(), next)
    }
    fn waiting(first: u64, last: u64) -> Option<Demand> {
        Some(Demand {
            first: QueueTicket(first),
            last: QueueTicket(last),
        })
    }

    #[test]
    fn whoever_is_idle_goes_first_and_then_who_is_late() {
        let now = straumr_base::time::Reading::system();
        let mut places = places(now, 5);
        assert!(
            places
                .enter(crate::test_id(3), Stage::Idle(now + STEP))
                .kept()
        );
        assert!(places.enter(crate::test_id(4), Stage::Idle(now)).kept());
        assert!(places.enter(crate::test_id(5), Stage::Busy).kept());
        let limit = 5;
        assert_eq!(
            evict(&mut places, None, limit, now),
            (vec![], Deadline::Never)
        );
        // Free places come first.
        let covered = evict(&mut places, waiting(0, 1), limit + 2, now);
        assert_eq!(covered, (vec![], Deadline::Never));

        // Although the others have been there for longer.
        let late = now + STEP * 3;
        assert_eq!(
            evict(&mut places, waiting(0, 0), limit, late).0,
            [4].map(crate::test_id)
        );
        assert_eq!(
            evict(&mut places, waiting(0, 2), limit, late).0,
            [3, 1].map(crate::test_id)
        );
        assert!(!places.enter(crate::test_id(1), Stage::Busy).kept());
        assert!(places.close(crate::test_id(1)) && places.evicted(crate::test_id(1)));
        assert!(!places.close(crate::test_id(2)));
    }

    /// Several are idle all along, so that one that is counted twice, or not at all, shows.
    #[test]
    fn the_numbers_follow_every_place() {
        let now = straumr_base::time::Reading::system();
        let mut places = places(now, 5);
        let stats = crate::ServerStats::new(Arc::clone(&places.counts));
        let mut are = |open: u32, idle: u32, change: &mut dyn FnMut(&mut Places<()>)| {
            change(&mut places);
            let told = stats.connections();
            assert_eq!((told.open, told.idle), (open, idle));
            let counted = places.held.values().filter(|place| place.is_idle());
            assert_eq!(counted.count(), idle as usize);
        };
        let enter = |id, stage| {
            move |places: &mut Places<()>| {
                let _entered = places.enter(crate::test_id(id), stage);
            }
        };
        are(5, 0, &mut |_| {});
        for (id, idle) in [(1, 1), (2, 2), (3, 3)] {
            are(5, idle, &mut enter(id, Stage::Idle(now)));
        }
        are(5, 3, &mut enter(3, Stage::Idle(now + STEP)));
        are(5, 2, &mut enter(3, Stage::Head(Deadline::Never)));
        are(5, 3, &mut enter(3, Stage::Idle(now)));
        are(5, 2, &mut enter(3, Stage::Busy));
        are(5, 3, &mut enter(3, Stage::Idle(now)));
        // Nobody of this number.
        are(5, 3, &mut enter(9, Stage::Idle(now)));

        // The first has to go. Whatever it does until it has gone changes nothing.
        are(5, 2, &mut |places| {
            assert_eq!(
                evict(places, waiting(0, 0), 5, now).0,
                [1].map(crate::test_id)
            );
        });
        are(5, 2, &mut enter(1, Stage::Idle(now)));
        are(5, 2, &mut |places| assert!(places.close(crate::test_id(1))));
        are(5, 2, &mut |places| assert!(places.close(crate::test_id(1))));
        are(4, 2, &mut |places| {
            assert!(places.remove(crate::test_id(1)).is_some());
        });
        are(4, 2, &mut |places| {
            assert!(places.remove(crate::test_id(1)).is_none());
        });
        // One that goes without having closed, one that closes, and one that was never idle.
        are(3, 1, &mut |places| {
            assert!(places.remove(crate::test_id(2)).is_some());
        });
        are(3, 0, &mut |places| {
            assert!(!places.close(crate::test_id(3)));
        });
        are(2, 0, &mut |places| {
            assert!(places.remove(crate::test_id(3)).is_some());
        });
        are(2, 0, &mut |places| {
            assert_eq!(
                evict(places, waiting(1, 1), 2, now + STEP * 2).0,
                [4].map(crate::test_id)
            );
        });
        are(1, 0, &mut |places| {
            assert!(places.remove(crate::test_id(4)).is_some());
        });
        are(2, 0, &mut |places| {
            places.admit(crate::test_key(6, 0), now, ());
        });
    }

    /// A peer that has just come has its request on the way.
    #[test]
    fn nobody_goes_before_the_grace_is_over() {
        let now = straumr_base::time::Reading::system();
        let mut places = places(now, 1);
        let from = Deadline::At(now + STEP * 2);
        let none = |places: &mut Places<()>, at| evict(places, waiting(0, 0), 1, at);
        assert_eq!(none(&mut places, now), (vec![], from));
        // Handing it to the application ends that, and it is asked for the next.
        let entered = places.enter(crate::test_id(1), Stage::Busy);
        assert_eq!(entered, Entered::Kept { wake: false });
        let later = now + STEP * 9;
        assert_eq!(none(&mut places, later), (vec![], Deadline::Never));
        let entered = places.enter(crate::test_id(1), Stage::Idle(later));
        assert_eq!(entered, Entered::Kept { wake: true });
        // The first byte of the next one: that has a time of its own.
        assert!(places.enter(crate::test_id(1), places.head(later)).kept());
        assert_eq!(none(&mut places, later).1, Deadline::At(later + STEP * 2));
        assert_eq!(
            none(&mut places, later + STEP * 2).0,
            [1].map(crate::test_id)
        );

        places.grace = straumr_base::time::Timeout::Off;
        places.admit(crate::test_key(2, 0), now, ());
        let far = now + MAX_WAIT * 99;
        let left = evict(&mut places, waiting(5, 5), 2, far);
        assert_eq!(left, (vec![], Deadline::Never));
    }

    /// Who waited at the time that is asked about may be gone by then.
    #[test]
    fn whoever_is_idle_only_later_is_asked_again() {
        let now = straumr_base::time::Reading::system();
        let mut places = places(now, 1);
        let later = now + STEP;
        assert!(places.enter(crate::test_id(1), Stage::Idle(later)).kept());
        let asked = evict(&mut places, waiting(0, 0), 1, now);
        assert_eq!(asked, (vec![], Deadline::At(later)));
        assert_eq!(
            evict(&mut places, waiting(0, 0), 1, later).0,
            [1].map(crate::test_id)
        );
    }

    /// One that never leaves would otherwise count for everybody to come.
    #[test]
    fn an_eviction_covers_those_that_waited_for_it() {
        let now = straumr_base::time::Reading::system();
        let late = now + STEP * 2;
        let mut places = places(now, 3);
        assert_eq!(
            evict(&mut places, waiting(0, 1), 3, late).0,
            [1, 2].map(crate::test_id)
        );
        assert_eq!(evict(&mut places, waiting(0, 1), 3, late).0, []);
        // The first of them had enough. The other still counts on it.
        assert_eq!(evict(&mut places, waiting(1, 1), 3, late).0, []);
        assert_eq!(
            evict(&mut places, waiting(2, 2), 3, late).0,
            [3].map(crate::test_id)
        );
        assert_eq!(evict(&mut places, waiting(3, 3), 3, late).0, []);
        assert_eq!(places.remove(crate::test_id(1)), Some(()));
        assert_eq!((places.len(), places.free(3)), (2, 1));
    }

    /// Two were told to go for two peers. One of those got another place, and
    /// a third has come since: it is not covered by the mark that is left over.
    #[test]
    fn a_mark_that_is_left_over_covers_nobody_new() {
        let now = straumr_base::time::Reading::system();
        let late = now + STEP * 2;
        let mut places = places(now, 4);
        assert_eq!(
            evict(&mut places, waiting(0, 1), 4, late).0,
            [1, 2].map(crate::test_id)
        );
        assert!(places.enter(crate::test_id(3), Stage::Busy).kept());
        assert!(places.enter(crate::test_id(4), Stage::Busy).kept());
        assert_eq!(evict(&mut places, waiting(1, 2), 4, late).0, []);
        // So the accept loop is told as soon as somebody could go.
        assert_eq!(
            places.enter(crate::test_id(4), Stage::Idle(late)),
            Entered::Kept { wake: true }
        );
        assert_eq!(
            evict(&mut places, waiting(1, 2), 4, late).0,
            [4].map(crate::test_id)
        );
        assert_eq!(evict(&mut places, waiting(1, 2), 4, late).0, []);
    }

    /// Connection 2 leaves before 1, so its place goes to the first peer. The second
    /// does not wait for 1, and what that leaves in the end is for the third.
    #[test]
    fn a_place_that_comes_late_is_for_the_next_peer() {
        let now = straumr_base::time::Reading::system();
        let late = now + STEP * 2;
        // Whoever has to go besides may be idle or late with a head.
        for idle in [true, false] {
            let mut places = places(now, 3);
            for id in 1..=if idle { 3 } else { 2 } {
                assert!(places.enter(crate::test_id(id), Stage::Idle(now)).kept());
            }
            assert_eq!(
                evict(&mut places, waiting(0, 0), 3, late).0,
                [1].map(crate::test_id)
            );
            assert_eq!(
                evict(&mut places, waiting(0, 1), 3, late).0,
                [2].map(crate::test_id)
            );
            assert!(places.remove(crate::test_id(2)).is_some());
            places.admit(crate::test_key(4, 0), late, ());
            assert_eq!(
                evict(&mut places, waiting(1, 1), 3, late).0,
                [3].map(crate::test_id)
            );
            assert!(places.remove(crate::test_id(3)).is_some());
            places.admit(crate::test_key(5, 0), late, ());

            assert!(places.remove(crate::test_id(1)).is_some());
            assert!(places.enter(crate::test_id(4), Stage::Idle(late)).kept());
            let third = evict(&mut places, waiting(2, 2), 3, late);
            assert_eq!(third, (vec![], Deadline::Never));
        }
    }

    /// With never more than two in the queue, all places but one can be free in the
    /// end. If those who waited have given up, all can.
    #[test]
    fn places_that_come_late_add_up() {
        let now = straumr_base::time::Reading::system();
        let limit = 4;
        let idle = |places: &mut Places<()>, id: u64| {
            let since = now + Duration::from_secs(id);
            assert!(places.enter(crate::test_id(id), Stage::Idle(since)).kept());
        };
        let full = || {
            let mut places = places(now, limit as u64);
            for id in 1..=limit as u64 {
                idle(&mut places, id);
            }
            places
        };
        let at = now + STEP * 99;
        let one = |places: &mut Places<()>, first, last| {
            let gone = evict(places, waiting(first, last), limit, at).0;
            assert_eq!(gone.len(), 1);
            gone[0]
        };

        let mut places = full();
        let mut slow = vec![one(&mut places, 0, 0)];
        for peer in 1..limit as u64 {
            let quick = one(&mut places, peer - 1, peer);
            assert!(places.remove(quick).is_some());
            let id = limit as u64 + peer;
            places.admit(crate::test_key(id, 0), now, ());
            idle(&mut places, id);
            slow.push(one(&mut places, peer, peer));
        }
        // The last of them is quick as well.
        assert!(places.remove(slow.pop().unwrap()).is_some());
        places.admit(crate::test_key(99, 0), now, ());
        for id in slow {
            assert!(places.remove(id).is_some());
        }
        assert_eq!(places.free(limit), limit - 1);

        let mut places = full();
        let all = evict(&mut places, waiting(0, 3), limit, at).0;
        assert_eq!(all.len(), limit);
        assert_eq!(evict(&mut places, None, limit, at).0, []);
        for id in all {
            assert!(places.remove(id).is_some());
        }
        assert_eq!(places.free(limit), limit);
    }

    #[test]
    fn the_queue_numbers_whoever_waits() {
        let now = straumr_base::time::Reading::system();
        let mut queue = AdmissionQueue::new(Admission::default(), straumr_base::time::Timeout::Off);
        assert!(queue.demand().is_none());
        for i in 0..3 {
            queue.push(now, now, i).unwrap();
        }
        assert_eq!(admit(&mut queue, || now, |_| panic!()), Some(0));
        let demand = queue.demand().unwrap();
        assert_eq!(
            (demand.first, demand.last),
            (QueueTicket(1), QueueTicket(2))
        );
    }
}
