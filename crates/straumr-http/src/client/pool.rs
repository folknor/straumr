//! Connection admission and reuse. The pool never runs a connector.
use super::{
    dial::Driven,
    gate::{Gate, Look, Spot},
    *,
};
use crate::{
    RouteId, WeakRouteId,
    limits::{KNOWN_PATH_BYTES, KNOWN_PATHS},
    locks::PoolLock,
};
use std::sync::{
    Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
};
use straumr_base::{RankedGuard, panics::discard, wakers::wake_all};
use straumr_diagnostics::{Event, HttpRetirement as Retirement, report};

type Origins = HashMap<Arc<url::Origin>, Origin>;

pub(super) struct Pool {
    origins: PoolLock<Origins>,
    /// Numbers checkouts and the connections that come in, under the lock, and
    /// those that are lost, all in the order in which it happened. A clock could
    /// not tell: it may stand still between two of them, and requests from two
    /// runtimes need not share one.
    count: Arc<session::Sequence>,
    slots: Arc<Slots>,
    turn: Duration,
    pending: Arc<AtomicUsize>,
    max_origins: usize,
    max_connections_per_host: usize,
    max_idle: usize,
    /// For how long a route is remembered. If there is none, no connection can be used by others
    /// than the caller it was opened for.
    idle_time: Option<Duration>,
    /// The highest [`Known::lookup`] of all that were forgotten, or zero.
    /// Pool-wide to bound storage even after origins are evicted. Forgetting
    /// one origin can make an older answer for another uncached path unusable.
    /// The next caller then asks again.
    forgotten: AtomicU64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum RoutePartition {
    /// The connector finds the way for the origin.
    Shared,
    /// It has found it for the request.
    Chosen(RouteId),
}

/// The way that the connector has found for a path. It holds for later requests until it was not
/// used for as long as an idle connection stays. While they come, and any connection goes that
/// way, the connector is not asked again.
///
/// An entry that is of no more use stays for its number, until its place is needed.
struct Known {
    route: WeakRouteId,
    /// Of the question that this is the answer to, in the order of the pool. The answer to an
    /// earlier one can come later, and does not replace this.
    lookup: Stamp,
    /// The last use in the same order, which holds across runtimes, and on the clock of its own.
    used: Stamp,
    at: Instant,
}
type PathKey = (session::HomeId, Arc<str>);

/// A question to the connector, whose answer can be told to the pool.
pub(super) struct Asked {
    path: PathKey,
    lookup: Stamp,
}

/// Which connections a caller can use, and the question that this is the answer to, if the pool
/// has not heard of that.
pub(super) struct Way {
    pub partition: RoutePartition,
    pub asked: Option<Asked>,
}
pub(super) enum Recalled {
    Reused(Reservation),
    /// No connection that is free is known to go the way of the path.
    Ask(Asked),
}

/// Dials can be shared exactly where connections can. A different
/// runtime might not be running and can have its own clock.
#[derive(Clone, PartialEq, Eq, Hash)]
struct RouteKey(RoutePartition, session::HomeId);

/// The connections that a caller can use.
struct Wanted {
    key: RouteKey,
    /// What a dial asks for. A connection is used whatever it speaks.
    preferred: Protocol,
    /// Only those that came into the pool after this. None admits any age.
    after: Option<Stamp>,
}

/// All that the pool asks of a connection. As a trait object it ends what the compiler looks
/// through for `Send` in whoever has a client: see `session::pipe::Room`. The box is made once for
/// each connection.
trait Pooled: Send + Sync {
    fn reserve_at(&self, now: Instant, claim: Claim<'_>) -> Option<Reservation>;
    fn has_room(&self) -> bool;
    fn busy(&self) -> bool;
    fn excess(&self) -> bool;
    fn leaving(&self) -> bool;
    fn retire(self: Box<Self>, reason: Retirement);
}
impl Pooled for Entry {
    fn reserve_at(&self, now: Instant, claim: Claim<'_>) -> Option<Reservation> {
        Self::reserve_at(self, now, claim)
    }
    fn has_room(&self) -> bool {
        Self::has_room(self)
    }
    fn busy(&self) -> bool {
        Self::busy(self)
    }
    fn excess(&self) -> bool {
        Self::excess(self)
    }
    fn leaving(&self) -> bool {
        Self::leaving(self)
    }
    fn retire(self: Box<Self>, reason: Retirement) {
        Self::retire(*self, reason);
    }
}

struct Connection {
    route: RouteKey,
    protocol: Protocol,
    /// When it came into the pool.
    opened: Stamp,
    entry: Box<dyn Pooled>,
}

struct Origin {
    last_checkout: Stamp,
    idle_room: Arc<AtomicUsize>,
    connections: Vec<Connection>,
    /// The pool never owns the failure of a dial: its cause can itself own a client or a
    /// response. A gate that has one leaves this map first.
    gates: HashMap<RouteKey, Weak<Gate>>,
    waiting: HashMap<RouteKey, Weak<Waiting>>,
    paths: HashMap<PathKey, Known>,
    pending: Arc<AtomicUsize>,
}

/// Only admission mints a permit. Cancellation and successful publication
/// both release exactly one, regardless of references to the counter.
struct PendingDial(Arc<AtomicUsize>);

impl Drop for PendingDial {
    fn drop(&mut self) {
        self.0.fetch_sub(1, SeqCst);
    }
}

impl Origin {
    fn new(number: Stamp, max_idle: usize) -> Self {
        Self {
            last_checkout: number,
            idle_room: Arc::new(AtomicUsize::new(max_idle)),
            connections: Vec::new(),
            gates: HashMap::new(),
            waiting: HashMap::new(),
            paths: HashMap::new(),
            pending: Arc::default(),
        }
    }

    fn gate(&mut self, route: &RouteKey) -> Arc<Gate> {
        // It has failed while it is still here if nobody is left to see to it.
        let gate = self.gates.get(route).and_then(Weak::upgrade);
        if let Some(gate) = gate.filter(|gate| !gate.failed()) {
            return gate;
        }
        // A cancelled checkout need not take the pool lock.
        self.gates.retain(|_, gate| gate.strong_count() > 0);
        let gate = Arc::<Gate>::default();
        self.gates.insert(route.clone(), Arc::downgrade(&gate));
        gate
    }

    /// The connections of the route have it too.
    fn waiting(&mut self, route: &RouteKey, turn: Duration) -> Arc<Waiting> {
        if let Some(waiting) = self.waiting.get(route).and_then(Weak::upgrade) {
            return waiting;
        }
        self.waiting.retain(|_, w| w.strong_count() > 0);
        let waiting = Arc::new(Waiting::new(turn));
        self.waiting.insert(route.clone(), Arc::downgrade(&waiting));
        waiting
    }

    /// The peer chose HTTP/1, whose connections serve one caller each, so there
    /// is no dial worth waiting for. What it chose on a different route says
    /// nothing about ours. Ask before `prune`: a connection that is leaving
    /// tells as much as any other.
    fn fell_back(&self, route: &Wanted) -> bool {
        self.of(route).any(|c| c.protocol == Protocol::Http1)
    }

    fn of(&self, route: &Wanted) -> impl Iterator<Item = &Connection> {
        self.connections
            .iter()
            .filter(|c| c.route == route.key && c.opened.newer_than(route.after))
    }

    fn reserve(&self, route: &Wanted, now: Instant, claim: Claim<'_>) -> Option<Reservation> {
        self.of(route).find_map(|c| c.entry.reserve_at(now, claim))
    }

    /// Whether a caller that has just found no place should not dial for one yet:
    /// there is a place that is offered to somebody else, or it has an offer
    /// itself by now. If not, it gets no offer from here on.
    fn worth_waiting(&self, route: &Wanted, waiter: &Waiter) -> bool {
        let hidden = self.of(route).any(|c| c.entry.has_room());
        hidden || !waiter.resign()
    }

    fn begin_dial(&mut self) -> PendingDial {
        self.pending.fetch_add(1, SeqCst);
        PendingDial(Arc::clone(&self.pending))
    }
    fn dialing(&self) -> usize {
        self.pending.load(SeqCst)
    }

    fn evictable(&self) -> bool {
        self.dialing() == 0
            && !self
                .gates
                .values()
                .any(|gate| gate.upgrade().is_some_and(|gate| gate.in_use()))
            && !self.connections.iter().any(|c| c.entry.busy())
    }

    // Reservations and evictions both run under the topology lock, so a
    // connection that is idle or leaving stays so here. An entry that is
    // dropped retires its connection. Those that are to go in a moment anyway come first: see
    // [`EXCESS_FIRST`].
    fn evict(&mut self, reason: Retirement, excess: bool) -> bool {
        let spare = self.connections.iter().position(|c| {
            if excess {
                c.entry.excess()
            } else {
                !c.entry.busy()
            }
        });
        let Some(at) = spare else {
            return false;
        };
        self.connections.swap_remove(at).entry.retire(reason);
        true
    }

    fn prune(&mut self) {
        self.connections.retain(|c| !c.entry.leaving());
    }
}
/// The passes over all connections that could make room for another.
const EXCESS_FIRST: [bool; 2] = [true, false];

/// Nobody waits here for a connection that is in use. Only the polls of its caller read the
/// response that frees it, and that caller can be parked, or be the one that asks. So the wait
/// would have no other end than a timeout, and none at all without one. What is waited for
/// elsewhere in this file ends by itself.
///
/// This is the outcome of one request, whose caller has it as the error. So it is no event,
/// however useful it is to count: whoever wants that counts where the requests are made.
fn full(limit: PoolLimit) -> Error {
    Error::new(ErrorKind::PoolFull(limit))
}

pub(super) enum Checkout {
    Reused(Reservation),
    Dial(DialTicket),
    /// Another caller's dial, which that one did not see to its end.
    // In this order: the room is given back last.
    Dialed(Transport, DialTicket),
}

enum Entered {
    Ahead(Checkout),
    /// The spot also pins its origin, polled or not, until its dial fails. It can have the
    /// turn already.
    Behind(Wanted, Spot, Waiter),
}

/// The right to dial, and the room for the connection. If it has a spot at the gate, the turn
/// goes on only after checkin, so that callers of HTTP/2 can share the first connection or
/// hear of its failure before they dial. Only [`Dialing`] may keep one from one poll to the
/// next: the gate can look after that and not after a ticket by itself.
pub(super) struct DialTicket {
    lease: DialLease,
    // Whoever waits at the gate goes on when it is dropped, and must find
    // the host's and the client's room given back by then.
    spot: Option<Spot>,
}

/// The transport can wait at a gate with this lease. It cannot
/// retain a spot on that gate through the lease.
pub(super) struct DialLease {
    pool: Arc<Pool>,
    key: Arc<url::Origin>,
    route: RouteKey,
    preferred: Protocol,
    home: Home,
    pending: PendingDial,
    slot: Slot,
}

impl DialTicket {
    pub fn granted(&self) -> bool {
        self.lease.slot.granted()
    }

    /// Ready once it is [`granted`](Self::granted).
    pub fn slot(&self) -> impl Future<Output = Result<()>> + Send + use<> {
        self.lease.slot.wait()
    }

    pub fn home(&self) -> &Home {
        &self.lease.home
    }

    pub fn gate(&self) -> Option<&Arc<Gate>> {
        self.spot.as_ref().map(Spot::gate)
    }

    /// As [`Spot::dials`].
    pub fn dials(&self, dial: Weak<dyn Driven>) -> Option<Error> {
        self.spot.as_ref()?.dials(dial)
    }

    /// Its caller was not there at the end, so whoever has the turn next does the checkin.
    pub fn hand_over(mut self, transport: Transport, end: Deadline) {
        let Some(spot) = self.spot.take() else {
            return discard(transport);
        };
        let number = self.lease.pool.count.issue();
        spot.finish(transport, self.lease, number, end);
    }

    pub fn connected(
        self,
        transport: Transport,
        cfg: &Arc<Settings>,
        clock: &Arc<dyn Clock>,
    ) -> Result<Reservation> {
        // Dropped from the last to the first.
        let Self {
            spot,
            lease:
                DialLease {
                    pending,
                    slot,
                    pool,
                    key,
                    route,
                    preferred,
                    home,
                },
        } = self;
        let protocol = transport.route.protocol();
        let (entry, reservation) = session::spawn(
            slot.grant()?,
            transport,
            preferred,
            Arc::clone(cfg),
            &home,
            Arc::clone(clock),
        )?;
        let mut origins = pool.lock();
        let Some(origin) = origins.get_mut(&key) else {
            // It is reported.
            drop(origins);
            return Err(Error::invariant());
        };
        let waiting = origin.waiting(&route, pool.turn);
        let opened = entry.join(Arc::clone(&origin.idle_room), waiting, &pool.count);
        origin.connections.push(Connection {
            route,
            protocol,
            opened,
            entry: Box::new(entry),
        });
        // Replace the dial with its connection atomically for the host cap.
        drop(pending);
        // Whoever gets the gate next can start another dial at once. As many of
        // the rest as there are places have to see the new connection as well.
        drop(origins);
        if let Some(spot) = spot.as_ref().filter(|_| protocol == Protocol::Http1) {
            // Nobody has to wait any more, and not for one another either.
            spot.stir();
        }
        reservation.share();
        drop(spot);
        Ok(reservation)
    }

    pub fn connection(&self) -> ClientConnection {
        self.lease.slot.connection()
    }

    /// Whoever waits for this dial is given its failure too, unless that is only
    /// the end of the time that this request had, or may be: they have their own,
    /// and go on to dial one after the other. The same error, with the
    /// connection that it is about, is returned for whoever's dial it was.
    pub fn failed(self, error: Error) -> Error {
        let connection = self.connection();
        let error = error.of_dial(connection);
        report!(error.dial_failed(connection));
        // Detach the failed gate first. All who have a spot there get this answer, even if
        // another dial begins or ends before they run. A later checkout gets a fresh gate.
        let mut waiting = Vec::new();
        if error.is_shared()
            && let Some(spot) = &self.spot
        {
            let mut origins = self.lease.pool.lock();
            if let Some(origin) = origins.get_mut(&self.lease.key) {
                origin.gates.retain(|_, gate| !spot.is_at(gate));
            }
            waiting = spot.fail(error.clone());
        }
        drop(self);
        wake_all(waiting);
        error
    }
}

impl Pool {
    /// All that it opens is for this `purpose`.
    pub fn new(cfg: &Config, purpose: ClientPurpose) -> Arc<Self> {
        Arc::new(Self {
            origins: PoolLock::default(),
            count: Arc::default(),
            slots: Slots::new(cfg.limits.connections, purpose),
            turn: OFFER_TIME,
            pending: Arc::new(AtomicUsize::new(cfg.limits.pending_dials)),
            max_origins: cfg.limits.origins,
            max_connections_per_host: cfg.max_connections_per_host,
            max_idle: cfg.idle_pool.map_or(0, |p| p.max_per_host.get()),
            idle_time: cfg.idle_pool.map(|p| p.timeout.get()),
            forgotten: AtomicU64::new(0),
        })
    }

    /// The topology is whole after each statement under this, so a panic with it costs the
    /// one who panics and nobody else. A place, a slot and the count of a dial go back when
    /// the value is dropped that stands for them. No code of the caller's runs under it: the
    /// only wakes are those of a pump, which the executor of this client runs.
    fn lock(&self) -> RankedGuard<'_, Origins> {
        self.origins.lock()
    }

    /// The lock is held, so the order of the numbers is that of the events.
    fn number(&self, _: &mut RankedGuard<'_, Origins>) -> Stamp {
        self.count.issue()
    }

    /// The number of a loss that is found just now.
    pub fn lost(&self) -> Stamp {
        self.count.issue()
    }

    fn forget(&self, lookup: Stamp) {
        self.forgotten.fetch_max(lookup.get(), SeqCst);
    }

    /// A place on a connection that is known to go the way of `path`. If there is none, the
    /// connector has to be asked, also if the way itself is known: the route of a new connection is
    /// always a new answer. Whoever can wait leaves alone what is offered to others, as in
    /// [`Self::enter`].
    pub fn recall(
        &self,
        key: &url::Origin,
        preferred: Protocol,
        path: Arc<str>,
        home: &Home,
        after: Option<Stamp>,
        deadline: &Cutoff,
    ) -> Result<Recalled> {
        // As in `checkout`.
        let now = straumr_time::now(deadline.clock().as_ref());
        if deadline.end().passed(now) {
            return Err(Error::timeout(ConnectStage::Pool, deadline.end()));
        }
        let path = (home.id(), path);
        let mut origins = self.lock();
        let number = self.number(&mut origins);
        // None admits any age.
        let ask = |path| {
            Ok(Recalled::Ask(Asked {
                path,
                lookup: number,
            }))
        };
        let Some(origin) = origins.get_mut(key) else {
            return ask(path);
        };
        origin.last_checkout = number;
        let known = origin.paths.get(&path).filter(|known| {
            let idle = now.saturating_duration_since(known.at);
            self.idle_time.is_some_and(|time| idle < time)
        });
        let Some(route) = known.and_then(|known| known.route.upgrade()) else {
            return ask(path);
        };
        let route = Wanted {
            key: RouteKey(RoutePartition::Chosen(route), home.id()),
            preferred,
            after,
        };
        let claim = if preferred == Protocol::Http2 && !origin.fell_back(&route) {
            Claim::Newcomer
        } else {
            Claim::Any
        };
        let Some(place) = origin.reserve(&route, now, claim) else {
            return ask(path);
        };
        if let Some(known) = origin.paths.get_mut(&path) {
            (known.used, known.at) = (number, now);
        }
        Ok(Recalled::Reused(place))
    }

    /// The answer to the question, unless there is that of a later one. One that began before
    /// something was forgotten may be older than that.
    fn learn(&self, origin: &mut Origin, asked: Asked, route: &RouteId, used: Stamp, now: Instant) {
        let Asked { path, lookup } = asked;
        if self.idle_time.is_none() || path.1.len() > KNOWN_PATH_BYTES {
            return;
        }
        let last = match origin.paths.get(&path) {
            Some(known) => known.lookup.get(),
            None => self.forgotten.load(SeqCst),
        };
        if lookup.get() <= last {
            return;
        }
        if origin.paths.len() >= KNOWN_PATHS && !origin.paths.contains_key(&path) {
            let oldest = origin.paths.iter().min_by_key(|(_, known)| known.used);
            let oldest = oldest.map(|(path, _)| path.clone());
            if let Some(known) = oldest.and_then(|path| origin.paths.remove(&path)) {
                self.forget(known.lookup);
            }
        }
        let known = Known {
            route: route.downgrade(),
            lookup,
            used,
            at: now,
        };
        origin.paths.insert(path, known);
    }

    /// The answer to a request that has no more time to use it. It came in time, so it counts.
    fn hear(&self, key: &url::Origin, way: &RoutePartition, asked: Option<Asked>, now: Instant) {
        let (Some(asked), RoutePartition::Chosen(way)) = (asked, way) else {
            return;
        };
        let mut origins = self.lock();
        let used = self.number(&mut origins);
        match origins.get_mut(key) {
            Some(origin) => self.learn(origin, asked, way, used, now),
            None => self.forget(asked.lookup),
        }
    }

    /// The gate is for callers that may have to wait for each other's dial.
    /// If somebody is ahead there, this returns it. Otherwise it is one step
    /// from here to the claim of a slot, so a caller that evicts an origin
    /// gets the slot it freed.
    fn enter(
        self: &Arc<Self>,
        key: &Arc<url::Origin>,
        route: Wanted,
        asked: Option<Asked>,
        home: &Home,
        now: Instant,
        evicted: &mut Option<usize>,
    ) -> Result<Entered> {
        // The guard lives only inside the closure. Releasing a waiter or
        // passing the turn can wake arbitrary callers, even on unwind.
        let mut waiter = None;
        let mut turn = None;
        (|| {
            let mut origins = self.lock();
            let number = self.number(&mut origins);
            if origins.len() >= self.max_origins && !origins.contains_key(key) {
                let victim = origins
                    .iter()
                    .filter(|(_, p)| p.evictable())
                    .min_by_key(|(_, p)| p.last_checkout)
                    .map(|(k, _)| Arc::clone(k));
                let Some(victim) = victim else {
                    // Without a place for this answer, no earlier one may pass for the last.
                    if let Some(asked) = asked {
                        self.forget(asked.lookup);
                    }
                    return Err(full(PoolLimit::Origins));
                };
                // Dropping the connections makes room at once.
                let Some(removed) = origins.remove(&victim) else {
                    // It is reported.
                    drop(origins);
                    return Err(Error::invariant());
                };
                let lookups = removed.paths.values().map(|known| known.lookup);
                if let Some(last) = lookups.max() {
                    self.forget(last);
                }
                *evicted = Some(removed.connections.len());
                for connection in removed.connections {
                    connection.entry.retire(Retirement::EvictedForOriginLimit);
                }
            }
            let origin = origins
                .entry(Arc::clone(key))
                .or_insert_with(|| Origin::new(number, self.max_idle));
            origin.last_checkout = number;
            // Whether or not there is a connection for it: the way is known all the same, and may
            // not be that of the last answer.
            if let (Some(asked), RoutePartition::Chosen(way)) = (asked, &route.key.0) {
                self.learn(origin, asked, way, number, now);
            }
            let fell_back = origin.fell_back(&route);
            origin.prune();
            // Only a dial for HTTP/2 is worth waiting for: its connection can take the
            // requests of several callers.
            let shares =
                self.idle_time.is_some() && route.preferred == Protocol::Http2 && !fell_back;
            let claim = if shares { Claim::Newcomer } else { Claim::Any };
            // A place can have come free since somebody had to dial for want of one.
            // Whoever can have it neither waits for that dial nor shares its failure.
            let mut place = origin.reserve(&route, now, claim);
            if shares && place.is_none() {
                // Only now, or a pump would offer places to a caller that waits for nothing,
                // and arm a timer for each.
                let joined = waiter.insert(
                    origin
                        .waiting(&route.key, self.turn)
                        .admit(route.after, &self.pending)
                        .ok_or_else(|| full(PoolLimit::PendingDials))?,
                );
                place = origin.reserve(&route, now, Claim::Waiter(joined));
            }
            if let Some(reservation) = place {
                return Ok(Entered::Ahead(Checkout::Reused(reservation)));
            }
            if let Some(joined) = waiter.as_ref() {
                let spot = turn.insert(origin.gate(&route.key).join());
                if !spot.claim() || spot.has_finished() || origin.worth_waiting(&route, joined) {
                    drop(origins);
                    return Ok(Entered::Behind(
                        route,
                        turn.take().unwrap(),
                        waiter.take().unwrap(),
                    ));
                }
            }
            self.take(key, &route, home, turn.take(), now, origins)
                .map(Entered::Ahead)
        })()
    }

    /// Waits for a place on a matching connection and for the turn to dial at once. A wake
    /// promises nothing: the connection may be gone again, and the turn too if this was not
    /// polled for a while.
    ///
    /// Whoever has the turn waits a little longer for a place that is only hidden by an offer
    /// to somebody else, for that one to take it or not. Then this takes any that is free, or
    /// a connection that somebody else has dialled and left, or dials.
    async fn admit(
        self: &Arc<Self>,
        key: &Arc<url::Origin>,
        route: &Wanted,
        home: &Home,
        // The turn goes on after the last look for a place, and after any offer.
        spot: Spot,
        waiter: Waiter,
        clock: &Arc<dyn Clock>,
    ) -> Result<Checkout> {
        let mut spot = Some(spot);
        // Dropped first.
        let waiter = waiter;
        // One for each time that it has the turn, however often it is polled meanwhile.
        let mut patience: Option<Alarm> = None;
        let mut over = false;
        std::future::poll_fn(|cx| {
            loop {
                waiter.watch(cx.waker());
                let Some(own) = &spot else {
                    return Poll::Pending;
                };
                let mine = match own.look(cx.waker()) {
                    Look::Mine(grant) => Some(grant),
                    Look::Waits => None,
                    Look::Failed(error) => {
                        // As in `enter`: that dial may not be needed any more. Nothing
                        // pins the origin behind a failed gate, so it can be gone.
                        let now = straumr_time::now(clock.as_ref());
                        let reused = self
                            .lock()
                            .get(key)
                            .and_then(|o| o.reserve(route, now, Claim::Any));
                        return Poll::Ready(match reused {
                            Some(reservation) => Ok(Checkout::Reused(reservation)),
                            None => {
                                // Without a connection no dial has failed: nobody is left to
                                // look after them.
                                if let Some(connection) = error.connection() {
                                    report!(Event::HttpDialFailureReused { connection });
                                }
                                Err(error)
                            }
                        });
                    }
                };
                let now = straumr_time::now(clock.as_ref());
                if let Some(grant) = &mine {
                    waiter.lead();
                    grant.sort_out(route.after, now);
                } else {
                    (patience, over) = (None, false);
                }
                let origins = self.lock();
                if own.gate().failed() {
                    // Since the look above. By now this can be another origin, whose
                    // connections and waiters are not ours.
                    drop(origins);
                    continue;
                }
                let Some(origin) = origins.get(key) else {
                    // It is reported.
                    drop(origins);
                    return Poll::Ready(Err(Error::invariant()));
                };
                if let Some(place) = origin.reserve(route, now, Claim::Waiter(&waiter)) {
                    return Poll::Ready(Ok(Checkout::Reused(place)));
                }
                // After a fallback nobody waits for anybody.
                if origin.fell_back(route) {
                    if waiter.resign() {
                        return Poll::Ready(self.take(key, route, home, None, now, origins));
                    }
                } else if let Some(grant) = &mine {
                    if let Some((transport, lease)) = grant.take_over(route.after, now) {
                        drop(origins);
                        let ticket = DialTicket {
                            lease,
                            spot: spot.take(),
                        };
                        return Poll::Ready(Ok(Checkout::Dialed(transport, ticket)));
                    }
                    if !origin.worth_waiting(route, &waiter) || over && waiter.resign() {
                        let spot = spot.take();
                        return Poll::Ready(self.take(key, route, home, spot, now, origins));
                    }
                }
                drop(origins);
                if waiter.offered() {
                    continue;
                }
                if mine.is_some() {
                    let end = || Cutoff::after(Arc::clone(clock), self.turn).alarm();
                    if patience.get_or_insert_with(end).poll(cx).is_ready() {
                        over = true;
                        continue;
                    }
                    own.leave_open();
                } else {
                    own.attend(home, clock, self.turn);
                }
                return Poll::Pending;
            }
        })
        .await
    }

    /// Nothing starts and no wait ends well past `deadline`. The lock is no
    /// such wait, so the caller judges what this returns once more.
    ///
    /// `preferred` is what a dial will ask for. An open connection is used whatever it
    /// speaks, but only if it came into the pool after `after`. With the time at
    /// which a connection was lost ([`session::Loss::retired`]) that leaves out all
    /// that have been idle since before then and can be as dead. None takes any.
    pub async fn checkout(
        self: &Arc<Self>,
        key: &Arc<url::Origin>,
        preferred: Protocol,
        way: Way,
        home: &Home,
        after: Option<Stamp>,
        deadline: &Cutoff,
    ) -> Result<Checkout> {
        let Way { partition, asked } = way;
        let timeout = || Error::timeout(ConnectStage::Pool, deadline.end());
        // The clock is the caller's own code, so it is not asked with the
        // lock held.
        let now = straumr_time::now(deadline.clock().as_ref());
        if deadline.end().passed(now) {
            self.hear(key, &partition, asked, now);
            return Err(timeout());
        }
        let mut evicted = None;
        let route = Wanted {
            key: RouteKey(partition, home.id()),
            preferred,
            after,
        };
        let entered = self.enter(key, route, asked, home, now, &mut evicted);
        if let Some(connections) = evicted {
            report!(Event::HttpOriginEvicted {
                purpose: self.slots.purpose(),
                connections
            });
        }
        match entered? {
            Entered::Ahead(checkout) => Ok(checkout),
            Entered::Behind(route, spot, waiter) => {
                let admit = self.admit(key, &route, home, spot, waiter, deadline.clock());
                deadline.race(admit, timeout()).await
            }
        }
    }

    /// The slot of a dial may still have to be waited for.
    ///
    /// The locked decision owns no turn. Its guard is gone before this
    /// function can drop the spot or attach it to a ticket.
    fn take(
        self: &Arc<Self>,
        key: &Arc<url::Origin>,
        route: &Wanted,
        home: &Home,
        spot: Option<Spot>,
        now: Instant,
        origins: RankedGuard<'_, Origins>,
    ) -> Result<Checkout> {
        match self.decide(key, route, now, origins)? {
            Decision::Reused(place) => Ok(Checkout::Reused(place)),
            Decision::Dial(pending, slot) => Ok(Checkout::Dial(DialTicket {
                lease: DialLease {
                    pool: Arc::clone(self),
                    key: Arc::clone(key),
                    route: route.key.clone(),
                    preferred: route.preferred,
                    home: home.clone(),
                    pending,
                    slot,
                },
                spot,
            })),
        }
    }

    fn decide(
        &self,
        key: &Arc<url::Origin>,
        route: &Wanted,
        now: Instant,
        mut origins: RankedGuard<'_, Origins>,
    ) -> Result<Decision> {
        let Some(origin) = origins.get_mut(key) else {
            // It is reported.
            drop(origins);
            return Err(Error::invariant());
        };
        origin.prune();
        if let Some(reservation) = origin.reserve(route, now, Claim::Any) {
            return Ok(Decision::Reused(reservation));
        }
        if origin.connections.len() + origin.dialing() >= self.max_connections_per_host
            && !EXCESS_FIRST
                .into_iter()
                .any(|excess| origin.evict(Retirement::EvictedForHost, excess))
        {
            return Err(full(PoolLimit::ConnectionsPerHost));
        }
        let pending = origin.begin_dial();
        // Every slot that is on its way back is good for one waiting caller.
        // If they are all spoken for, an eviction sends another one back.
        let slot = loop {
            if let Some(slot) = self.slots.claim() {
                break slot;
            }
            let evicted = EXCESS_FIRST.into_iter().any(|excess| {
                origins
                    .values_mut()
                    .any(|origin| origin.evict(Retirement::EvictedForClient, excess))
            });
            if !evicted {
                return Err(full(PoolLimit::Connections));
            }
        };
        Ok(Decision::Dial(pending, slot))
    }
}

enum Decision {
    Reused(Reservation),
    Dial(PendingDial, Slot),
}

#[cfg(all(test, feature = "tokio"))]
mod tests;
