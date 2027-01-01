//! Connection admission and reuse. The pool never runs a connector.
use super::{dial::Driven, *};
use crate::session::Retirement;
use crate::telemetry::Event;
use crate::{
    RouteEpoch, RouteId, RouteWatch, WeakRouteId,
    locks::PoolLock,
    scheduler::{self, Admission, slots::Granted},
};
use std::sync::{
    Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
};
use straumr_base::time::Reading;
use straumr_base::{RankedGuard, panics::discard, wakers::wake_all};
use straumr_diagnostics::report;

use crate::tuning::pool::{KNOWN_PATH_BYTES, KNOWN_PATHS, OFFER_TIME};

type Origins = HashMap<Arc<url::Origin>, Origin>;

/// A route can own a connector's description with an arbitrary destructor.
/// Release the lock first, even on an early return or during unwinding.
struct Locked<'a> {
    origins: RankedGuard<'a, Origins>,
    retired: Vec<RouteKey>,
}
impl std::ops::Deref for Locked<'_> {
    type Target = Origins;
    fn deref(&self) -> &Origins {
        &self.origins
    }
}
impl std::ops::DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut Origins {
        &mut self.origins
    }
}

pub(super) struct Pool {
    origins: PoolLock<Origins>,
    /// Numbers checkouts and the connections that come in, under the lock, and
    /// those that are lost, all in the order in which it happened. A clock could
    /// not tell: it may stand still between two of them, and requests from two
    /// runtimes need not share one.
    count: Arc<scheduler::Sequence>,
    slots: Arc<Slots>,
    turn: Duration,
    pending: scheduler::Permits,
    max_origins: OriginCount,
    max_connections_per_host: ConnectionsPerHost,
    max_idle: Option<NonZeroUsize>,
    /// For how long a route is remembered. If there is none, no connection can be used by others
    /// than the caller it was opened for.
    idle_time: Option<straumr_base::time::Timeout>,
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

mod memory;
pub(super) use memory::Question;
use memory::{Asked, Known, PathKey};

/// A fresh answer can only belong to a selected route. An Elsewhere
/// checkout reuses the decision without recording it a second time.
pub(super) enum Way {
    Recorded(Arc<url::Origin>, Home, RoutePartition),
    Answer(Asked, RouteId),
}
impl Way {
    pub(super) fn take_answer(&mut self) -> Self {
        let next = match self {
            Self::Recorded(key, home, p) => {
                Self::Recorded(Arc::clone(key), home.clone(), p.clone())
            }
            Self::Answer(a, id) => Self::Recorded(
                Arc::clone(&a.origin),
                a.home.clone(),
                RoutePartition::Chosen(id.clone()),
            ),
        };
        std::mem::replace(self, next)
    }
}
pub(super) enum Recalled {
    Reused(Reservation),
    /// No connection that is free is known to go the way of the path.
    Ask(Asked),
}

/// Who can use the same connections. A different runtime might not be running and can have its own
/// clock. Dials are shared only here too, and only by those whose [`Network`] allows it.
#[derive(Clone, PartialEq, Eq, Hash)]
struct RouteKey(RoutePartition, session::HomeId);

/// The connections that a caller can use.
struct Wanted {
    key: RouteKey,
    /// What a dial asks for. A connection is used whatever it speaks.
    preferred: HttpProtocol,
    /// Only those that came into the pool after this. None admits any age.
    after: Option<Stamp>,
}

/// All that the pool asks of a connection. As a trait object it ends what the compiler looks
/// through for `Send` in whoever has a client: see `session::admission::Room`. The box is made once for
/// each connection.
trait Pooled: Send + Sync {
    fn reserve_at(&self, now: Reading, claim: Claim<'_>) -> Option<Reservation>;
    fn has_room(&self) -> bool;
    fn busy(&self) -> bool;
    fn eviction(&self) -> scheduler::Eviction;
    fn leaving(&self) -> bool;
    fn retire(self: Box<Self>, reason: Retirement);
}
impl Pooled for Entry {
    fn reserve_at(&self, now: Reading, claim: Claim<'_>) -> Option<Reservation> {
        Self::reserve_at(self, now, claim)
    }
    fn has_room(&self) -> bool {
        Self::has_room(self)
    }
    fn busy(&self) -> bool {
        Self::busy(self)
    }
    fn eviction(&self) -> scheduler::Eviction {
        Self::eviction(self)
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
    protocol: HttpProtocol,
    /// When it came into the pool.
    opened: Stamp,
    entry: Box<dyn Pooled>,
}

struct Origin {
    last_checkout: Stamp,
    idle_room: scheduler::Permits,
    connections: Vec<Connection>,
    /// The route owns any shared dial error, which can itself hold a client.
    /// Only reservations, callers and the connections keep the route alive.
    routes: HashMap<RouteKey, Weak<Waiting>>,
    paths: HashMap<PathKey, Known>,
    pending: InFlight,
}

/// Only admission mints a permit. Cancellation and successful publication
/// both release exactly one, regardless of references to the counter.
struct PendingDial(Arc<AtomicUsize>);

#[derive(Default)]
struct InFlight(Arc<AtomicUsize>);

impl Drop for PendingDial {
    fn drop(&mut self) {
        self.0.fetch_sub(1, SeqCst);
    }
}

impl Origin {
    fn new(number: Stamp, max_idle: Option<NonZeroUsize>) -> Self {
        Self {
            last_checkout: number,
            idle_room: scheduler::Permits::new(max_idle.map_or(0, NonZeroUsize::get)),
            connections: Vec::new(),
            routes: HashMap::new(),
            paths: HashMap::new(),
            pending: InFlight::default(),
        }
    }

    fn waiting(
        &mut self,
        route: &RouteKey,
        turn: Duration,
        retired: &mut Vec<RouteKey>,
    ) -> Arc<Waiting> {
        if let Some(w) = self.routes.get(route).and_then(Weak::upgrade) {
            return w;
        }
        retired.extend(
            self.routes
                .extract_if(|_, w| w.strong_count() == 0)
                .map(|(key, _)| key),
        );
        let waiting = Arc::new(Waiting::new(turn));
        self.routes.insert(route.clone(), Arc::downgrade(&waiting));
        waiting
    }

    fn live(&self, route: &Wanted) -> impl Iterator<Item = HttpProtocol> {
        self.of(route)
            .filter(|c| !c.entry.leaving())
            .map(|c| c.protocol)
    }

    fn of(&self, route: &Wanted) -> impl Iterator<Item = &Connection> {
        self.connections
            .iter()
            .filter(|c| c.route == route.key && c.opened.newer_than(route.after))
    }

    fn reserve(&self, route: &Wanted, now: Reading, claim: Claim<'_>) -> Option<Reservation> {
        self.of(route).find_map(|c| c.entry.reserve_at(now, claim))
    }

    fn begin_dial(&mut self) -> PendingDial {
        self.pending.0.fetch_add(1, SeqCst);
        PendingDial(Arc::clone(&self.pending.0))
    }
    fn dialing(&self) -> usize {
        self.pending.0.load(SeqCst)
    }

    fn evictable(&self) -> bool {
        self.dialing() == 0
            && !self
                .routes
                .values()
                .any(|entry| entry.upgrade().is_some_and(|gate| gate.in_use()))
            && !self.connections.iter().any(|c| c.entry.busy())
    }

    fn candidates(&self) -> impl Iterator<Item = (usize, scheduler::Eviction)> {
        self.connections
            .iter()
            .enumerate()
            .map(|(i, c)| (i, c.entry.eviction()))
    }
    fn evict(&mut self, at: usize, reason: Retirement, retired: &mut Vec<RouteKey>) {
        let gone = self.connections.swap_remove(at);
        retired.push(gone.route);
        gone.entry.retire(reason);
    }
    fn prune(&mut self, retired: &mut Vec<RouteKey>) {
        retired.extend(
            self.connections
                .extract_if(.., |c| c.entry.leaving())
                .map(|c| c.route),
        );
    }
}
/// Nobody waits here for a connection that is in use. Only the polls of its caller read the
/// response that frees it, and that caller can be parked, or be the one that asks. So the wait
/// would have no other end than a timeout, and none at all without one. What is waited for
/// elsewhere in this file ends by itself.
///
/// This is the outcome of one request, whose caller has it as the error. So it is no event,
/// however useful it is to count: whoever wants that counts where the requests are made.
fn full(limit: PoolLimit) -> Error {
    Error::new(crate::Reason::PoolFull(limit))
}

pub(super) enum Checkout {
    Reused(Reservation),
    Dial(DialTicket),
    /// Another caller's dial, which that one did not see to its end.
    // In this order: the room is given back last.
    Dialed(Transport, DialTicket<Granted>),
}

enum Entered {
    Ahead(Checkout),
    /// The spot also pins its origin, polled or not, until its dial fails. It can have the
    /// turn already.
    Behind(Wanted, Waiter),
}

/// The right to dial, and the room for the connection. If it has a spot at the gate, the turn
/// goes on only after checkin, so that callers of HTTP/2 can share the first connection or
/// hear of its failure before they dial. Only [`Dialing`] may keep one from one poll to the
/// next: the gate can look after that and not after a ticket by itself.
pub(crate) struct DialTicket<S = Slot> {
    lease: DialLease<S>,
    // Whoever waits at the gate goes on when it is dropped, and must find
    // the host's and the client's room given back by then.
    spot: Option<Waiter>,
}

/// The transport can wait at a gate with this lease. It cannot
/// retain a spot on that gate through the lease.
pub(crate) struct DialLease<S = Granted> {
    pool: Arc<Pool>,
    key: Arc<url::Origin>,
    route: RouteKey,
    preferred: HttpProtocol,
    home: Home,
    pending: PendingDial,
    slot: S,
    handed_over: bool,
}

impl<S> DialTicket<S> {
    fn replace<T>(self, next: T) -> (S, DialTicket<T>) {
        let DialLease {
            pool,
            key,
            route,
            preferred,
            home,
            pending,
            slot,
            handed_over,
        } = self.lease;
        (
            slot,
            DialTicket {
                spot: self.spot,
                lease: DialLease {
                    pool,
                    key,
                    route,
                    preferred,
                    home,
                    pending,
                    slot: next,
                    handed_over,
                },
            },
        )
    }
    pub fn home(&self) -> &Home {
        &self.lease.home
    }

    pub fn gate(&self) -> Option<&Arc<Waiting>> {
        self.spot.as_ref().map(Waiter::gate)
    }

    /// As [`Waiter::dials`].
    pub fn dials(&self, dial: Weak<dyn Driven>) -> Option<Error> {
        self.spot.as_ref()?.dials(dial)
    }
}
impl DialTicket {
    pub fn connection(&self) -> ClientConnection {
        self.lease.slot.connection()
    }
    pub fn split(self) -> (Slot, DialTicket<ClientConnection>) {
        let id = self.connection();
        self.replace(id)
    }
    #[cfg(all(test, feature = "tokio", feature = "h2"))]
    fn connected(
        self,
        transport: Transport,
        cfg: &Arc<Settings>,
        clock: &straumr_base::Shared<dyn Clock>,
    ) -> Result<Reservation> {
        let (slot, ticket) = self.split();
        ticket.ready(slot.grant()?).connected(transport, cfg, clock)
    }
    #[cfg(all(test, feature = "tokio", feature = "h2"))]
    fn failed(self, error: Error) -> Error {
        let (slot, ticket) = self.split();
        drop(slot);
        ticket.failed(error)
    }
}
impl DialTicket<Granted> {
    /// Its caller was not there at the end, so whoever has the turn next does the checkin.
    pub fn hand_over(mut self, transport: Transport, end: Deadline) {
        self.lease.handed_over = true;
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
        clock: &straumr_base::Shared<dyn Clock>,
    ) -> Result<Reservation> {
        // Dropped from the last to the first.
        let Self {
            spot,
            lease:
                DialLease {
                    pending,
                    slot,
                    handed_over,
                    pool,
                    key,
                    route,
                    preferred,
                    home,
                },
        } = self;
        let protocol = transport.protocol();
        let (entry, reservation) = session::spawn(
            slot,
            transport,
            preferred,
            handed_over,
            Arc::clone(&cfg.session),
            &home,
            clock.clone(),
        )?;
        let mut origins = pool.lock();
        let Some(origin) = origins.origins.get_mut(&key) else {
            // It is reported.
            drop(origins);
            return Err(Error::invariant());
        };
        let waiting = origin.waiting(&route, pool.turn, &mut origins.retired);
        let opened = entry.join(origin.idle_room.clone(), waiting, &pool.count);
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
        let released = spot
            .as_ref()
            .filter(|_| protocol == HttpProtocol::Http1)
            .map(|spot| spot.fallback(opened))
            .unwrap_or_default();
        drop(origins);
        wake_all(released);
        reservation.share();
        drop(spot);
        Ok(reservation)
    }

    pub fn connection(&self) -> ClientConnection {
        self.lease.slot.connection()
    }
}
impl DialTicket<ClientConnection> {
    pub fn ready(self, grant: Granted) -> DialTicket<Granted> {
        debug_assert_eq!(self.lease.slot, grant.connection());
        self.replace(grant).1
    }
    pub fn help(&self, now: Reading) -> Option<Deadline> {
        self.spot.as_ref()?.help(now)
    }
    pub fn owner(&self) -> Option<scheduler::WaiterId> {
        self.spot.as_ref().map(Waiter::id)
    }
    /// Whoever waits for this dial is given its failure too, unless that is only
    /// the end of the time that this request had, or may be: they have their own,
    /// and go on to dial one after the other. Those who came after a change of network
    /// are not told of a dial from before it. The same error, with the
    /// connection that it is about, is returned for whoever's dial it was.
    pub fn failed(self, error: Error) -> Error {
        let connection = self.lease.slot;
        let error = error.of_dial(connection);
        report!(error.dial_failed(connection));
        // Only the callers registered at failure share this answer.
        let waiting = if error.is_shared()
            && let Some(spot) = &self.spot
        {
            let _origins = self.lease.pool.lock();
            spot.fail(&error)
        } else {
            Vec::new()
        };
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
            pending: scheduler::Permits::new(cfg.limits.pending_dials.0),
            max_origins: cfg.limits.origins,
            max_connections_per_host: cfg.max_connections_per_host,
            max_idle: cfg.idle_pool.map(|p| p.max_per_host),
            idle_time: cfg.idle_pool.map(|p| p.timeout.get()),
            forgotten: AtomicU64::new(0),
        })
    }

    /// The topology is whole after each statement under this, so a panic with it costs the
    /// one who panics and nobody else. A place, a slot and the count of a dial go back when
    /// the value is dropped that stands for them. No code of the caller's runs under it: the
    /// only wakes are those of a pump, which the executor of this client runs.
    fn lock(&self) -> Locked<'_> {
        Locked {
            origins: self.origins.lock(),
            retired: Vec::new(),
        }
    }

    /// The lock is held, so the order of the numbers is that of the events.
    fn number(&self, _: &mut Locked<'_>) -> Stamp {
        self.count.issue()
    }

    /// The number of a loss that is found just now.
    pub fn lost(&self) -> Stamp {
        self.count.issue()
    }

    /// The gate is for callers that may have to wait for each other's dial.
    /// If somebody is ahead there, this returns it. Otherwise it is one step
    /// from here to the claim of a slot, so a caller that evicts an origin
    /// gets the slot it freed.
    fn enter(
        self: &Arc<Self>,
        key: &Arc<url::Origin>,
        route: Wanted,
        (network, asked): (Network, Option<Asked>),
        home: &Home,
        now: Reading,
        evicted: &mut Option<usize>,
    ) -> Result<Entered> {
        // The guard lives only inside the closure. Releasing a waiter or
        // passing the turn can wake arbitrary callers, even on unwind.
        let mut waiter = None;

        (|| {
            let mut origins = self.lock();
            let number = self.number(&mut origins);
            let victim = scheduler::admit_origin(
                origins.contains_key(key),
                origins.len(),
                self.max_origins.get(),
                origins
                    .iter()
                    .map(|(k, o)| (k, o.last_checkout, o.evictable())),
            );
            let victim = match victim {
                Ok(victim) => victim.cloned(),
                Err(limit) => {
                    // Without a place for this answer, no earlier one may pass for the last.
                    if let Some(asked) = asked {
                        self.forget(asked.lookup);
                    }
                    return Err(full(limit));
                }
            };
            if let Some(victim) = victim {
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
                origins.retired.extend(removed.routes.into_keys());
                for connection in removed.connections {
                    origins.retired.push(connection.route);
                    connection.entry.retire(Retirement::EvictedForOriginLimit);
                }
            }
            let origin = origins
                .origins
                .entry(Arc::clone(key))
                .or_insert_with(|| Origin::new(number, self.max_idle));
            origin.last_checkout = number;
            // Whether or not there is a connection for it: the way is known all the same, and may
            // not be that of the last answer.
            if let (Some(asked), RoutePartition::Chosen(way)) = (asked, &route.key.0) {
                self.learn(origin, asked, way, number, now);
            }
            origin.prune(&mut origins.retired);
            // Only a dial for HTTP/2 is worth waiting for: its connection can take the
            // requests of several callers.
            let shares =
                self.idle_time.is_some() && scheduler::shares(route.preferred, origin.live(&route));
            let claim = if shares { Claim::Newcomer } else { Claim::Any };
            // A place can have come free since somebody had to dial for want of one.
            // Whoever can have it neither waits for that dial nor shares its failure.
            let mut place = origin.reserve(&route, now, claim);
            if shares && place.is_none() {
                // Only now, or a pump would offer places to a caller that waits for nothing,
                // and arm a timer for each.
                let joined = waiter.insert(
                    origin
                        .waiting(&route.key, self.turn, &mut origins.retired)
                        .admit(route.after, network, &self.pending)
                        .ok_or_else(|| full(PoolLimit::PendingDials))?,
                );
                place = origin.reserve(&route, now, Claim::Waiter(joined));
            }
            if let Some(reservation) = place {
                return Ok(Entered::Ahead(Checkout::Reused(reservation)));
            }
            if let Some(joined) = waiter.as_ref() {
                // The first poll performs the same decision as a wake. A
                // completed dial is collected outside the topology lock.
                if !joined.immediate(origin.of(&route).any(|c| c.entry.has_room()), now) {
                    drop(origins);
                    return Ok(Entered::Behind(
                        route,
                        waiter.take().expect("registered caller"),
                    ));
                }
            }
            // Nothing else is under way on the route that could make room.
            let decision = self.decide(key, &route, now, origins)?;
            self.take(key, &route, home, waiter.take(), decision)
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
        waiter: Waiter,
        clock: &straumr_base::Shared<dyn Clock>,
    ) -> Result<Checkout> {
        let mut spot = Some(waiter);
        let mut alarm = Alarm::off(clock.clone());
        std::future::poll_fn(|cx| {
            loop {
                let Some(own) = &spot else {
                    return Poll::Pending;
                };
                own.watch(cx.waker());
                let now = straumr_base::time::now(clock.as_ref());
                let finished; // Outlives the lock even on unwind.
                let origins = self.lock();
                if let Some(error) = own.failure() {
                    let reused = origins
                        .get(key)
                        .and_then(|o| o.reserve(route, now, Claim::Any));
                    drop(origins);
                    if let Some(place) = reused {
                        return Poll::Ready(Ok(Checkout::Reused(place)));
                    }
                    if let Some(connection) = error.connection() {
                        report!(Event::HttpDialFailureReused { connection });
                    }
                    return Poll::Ready(Err(error));
                }
                let Some(origin) = origins.get(key) else {
                    // It is reported.
                    drop(origins);
                    return Poll::Ready(Err(Error::invariant()));
                };
                if let Some(place) = origin.reserve(route, now, Claim::Waiter(own)) {
                    return Poll::Ready(Ok(Checkout::Reused(place)));
                }
                let hidden = origin.of(route).any(|c| c.entry.has_room());
                let action;
                (action, finished) =
                    own.decide(scheduler::fell_back(origin.live(route)), hidden, now);
                match action {
                    Admission::Independent => {
                        let decision = self.decide(key, route, now, origins)?;
                        return Poll::Ready(self.take(key, route, home, None, decision));
                    }
                    Admission::Dial => {
                        let decision = self.decide(key, route, now, origins)?;
                        // If this route has a dial under way that it does not go by, that ends,
                        // and can leave a connection for it, or the room.
                        if matches!(decision, Decision::Full(_)) && own.hold() {
                            continue;
                        }
                        let spot = spot.take();
                        return Poll::Ready(self.take(key, route, home, spot, decision));
                    }
                    Admission::Search | Admission::Failed => continue,
                    Admission::Yield(to) => {
                        drop(origins);
                        own.yielded(to);
                        continue;
                    }
                    Admission::Collect(_) => {
                        drop(origins);
                        let f = finished.expect("scheduled handover");
                        let ticket = DialTicket {
                            lease: f.ticket,
                            spot: spot.take().map(Waiter::ticket),
                        };
                        return Poll::Ready(Ok(Checkout::Dialed(f.transport, ticket)));
                    }
                    Admission::Discard(_) => {
                        drop(origins);
                        own.gate().clear(finished);
                        continue;
                    }
                    Admission::Wait => {
                        drop(origins);
                        own.attend(home, clock);
                        own.wait_on();
                    }
                    Admission::Blocked(end) => {
                        drop(origins);
                        own.gate().call();
                        alarm.set(end);
                        if alarm.poll(cx).is_ready() {
                            continue;
                        }
                    }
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
    ///
    /// `network` is that on which the request came here, or an earlier one of its time.
    pub async fn checkout(
        self: &Arc<Self>,
        preferred: HttpProtocol,
        way: Way,
        network: Network,
        after: Option<Stamp>,
        deadline: &Cutoff,
    ) -> Result<Checkout> {
        let (key, home, partition, asked) = match way {
            Way::Recorded(key, home, p) => (key, home, p, None),
            Way::Answer(a, id) => (
                Arc::clone(&a.origin),
                a.home.clone(),
                RoutePartition::Chosen(id),
                Some(a),
            ),
        };
        let (key, home) = (&key, &home);
        let timeout = || Error::timeout(ConnectStage::Pool, deadline.end());
        // The clock is the caller's own code, so it is not asked with the
        // lock held.
        let now = straumr_base::time::now(deadline.clock().as_ref());
        if deadline.end().passed(now).expect("one request clock") {
            self.hear(key, &partition, asked, now);
            return Err(timeout());
        }
        let mut evicted = None;
        let route = Wanted {
            key: RouteKey(partition, home.id()),
            preferred,
            after,
        };
        let entered = self.enter(key, route, (network, asked), home, now, &mut evicted);
        if let Some(connections) = evicted {
            report!(Event::HttpOriginEvicted {
                purpose: self.slots.purpose(),
                connections
            });
        }
        match entered? {
            Entered::Ahead(checkout) => Ok(checkout),
            Entered::Behind(route, waiter) => {
                let admit = self.admit(key, &route, home, waiter, deadline.clock());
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
        spot: Option<Waiter>,
        decision: Decision,
    ) -> Result<Checkout> {
        match decision {
            Decision::Full(limit) => Err(full(limit)),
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
                    handed_over: false,
                },
                spot: spot.map(Waiter::dialing),
            })),
        }
    }

    fn decide(
        &self,
        key: &Arc<url::Origin>,
        route: &Wanted,
        now: Reading,
        mut origins: Locked<'_>,
    ) -> Result<Decision> {
        let Some(origin) = origins.origins.get_mut(key) else {
            // It is reported.
            drop(origins);
            return Err(Error::invariant());
        };
        origin.prune(&mut origins.retired);
        if let Some(reservation) = origin.reserve(route, now, Claim::Any) {
            return Ok(Decision::Reused(reservation));
        }
        let victim = match scheduler::admit_host(
            origin.connections.len() + origin.dialing(),
            self.max_connections_per_host.get(),
            origin.candidates(),
        ) {
            Ok(victim) => victim,
            Err(limit) => return Ok(Decision::Full(limit)),
        };
        if let Some(at) = victim {
            origin.evict(at, Retirement::EvictedForHost, &mut origins.retired);
        }
        let pending = origin.begin_dial();
        // Every slot that is on its way back is good for one waiting caller.
        // If they are all spoken for, an eviction sends another one back.
        let slot = loop {
            if let Some(slot) = self.slots.claim() {
                break slot;
            }
            let (origin, at) = match scheduler::at_capacity(
                origins
                    .iter()
                    .flat_map(|(k, o)| o.candidates().map(move |(i, state)| ((k, i), state))),
            ) {
                Ok(victim) => victim,
                Err(limit) => return Ok(Decision::Full(limit)),
            };
            let key = Arc::clone(origin);
            origins
                .origins
                .get_mut(&key)
                .expect("selected from locked inventory")
                .evict(at, Retirement::EvictedForClient, &mut origins.retired);
        };
        Ok(Decision::Dial(pending, slot))
    }
}

enum Decision {
    Reused(Reservation),
    Dial(PendingDial, Slot),
    Full(PoolLimit),
}

#[cfg(all(test, feature = "tokio"))]
#[cfg(feature = "h2")]
mod tests;
