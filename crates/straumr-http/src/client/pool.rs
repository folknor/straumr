//! Connection admission and reuse. The pool never runs a connector.
use super::{
    dial::Dial,
    gate::{Gate, Look, Spot},
    *,
};
use std::sync::{
    MutexGuard, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
};
use straumr_base::{
    Lock,
    panics::{discard, wake_all},
};
use straumr_diagnostics::{Event, HttpRetirement as Retirement, report};

type Origins = HashMap<Arc<url::Origin>, Origin>;

pub(super) struct Pool {
    origins: Lock<Origins>,
    /// Numbers checkouts and the connections that come in, under the lock, and
    /// those that are lost, all in the order in which it happened. A clock could
    /// not tell: it may stand still between two of them, and requests from two
    /// runtimes need not share one.
    count: Arc<AtomicU64>,
    slots: Arc<Slots>,
    max_origins: usize,
    max_connections_per_host: usize,
    max_idle: usize,
    /// A connection can be used by others than the caller it was opened for.
    reuses: bool,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum RoutePartition {
    Shared,
    Path(String),
}

/// Dials can be shared exactly where connections can. A different
/// runtime might not be running and can have its own clock.
#[derive(Clone, PartialEq, Eq, Hash)]
struct RouteKey(RoutePartition, session::HomeId);

/// The connections that a caller can use.
struct Wanted {
    key: RouteKey,
    /// Only those that came into the pool after this. Zero is before all of them.
    after: u64,
}

struct Connection {
    route: RouteKey,
    protocol: Protocol,
    /// When it came into the pool.
    opened: u64,
    entry: Entry,
}

struct Origin {
    last_checkout: u64,
    idle_room: Arc<AtomicUsize>,
    connections: Vec<Connection>,
    /// The pool never owns the failure of a dial: its cause can itself own a client or a
    /// response. A gate that has one leaves this map first.
    gates: HashMap<RouteKey, Weak<Gate>>,
    waiting: HashMap<RouteKey, Weak<Waiting>>,
    // One clone per outstanding dial. Clones are minted only under the
    // topology lock. Dropping a cancelled dial needs no lock or cleanup task.
    pending: Arc<()>,
}

impl Origin {
    fn new(number: u64, max_idle: usize) -> Self {
        Self {
            last_checkout: number,
            idle_room: Arc::new(AtomicUsize::new(max_idle)),
            connections: Vec::new(),
            gates: HashMap::new(),
            waiting: HashMap::new(),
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
    fn waiting(&mut self, route: &RouteKey) -> Arc<Waiting> {
        if let Some(waiting) = self.waiting.get(route).and_then(Weak::upgrade) {
            return waiting;
        }
        self.waiting.retain(|_, w| w.strong_count() > 0);
        let waiting = Arc::default();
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
            .filter(|c| c.route == route.key && c.opened > route.after)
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

    fn dialing(&self) -> usize {
        Arc::strong_count(&self.pending) - 1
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
    // dropped retires its connection.
    fn evict(&mut self, reason: Retirement) -> bool {
        let spare = self.connections.iter().position(|c| !c.entry.busy());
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
    pool: Arc<Pool>,
    key: Arc<url::Origin>,
    route: RouteKey,
    home: Home,
    pending: Arc<()>,
    slot: Slot,
    // Whoever waits at the gate goes on when it is dropped, and must find
    // the host's and the client's room given back by then.
    spot: Option<Spot>,
}

impl DialTicket {
    pub fn granted(&self) -> bool {
        self.slot.granted()
    }

    /// Ready once it is [`granted`](Self::granted).
    pub fn slot(&self) -> impl Future<Output = ()> + Send + use<> {
        self.slot.wait()
    }

    pub fn home(&self) -> &Home {
        &self.home
    }

    pub fn gate(&self) -> Option<&Arc<Gate>> {
        self.spot.as_ref().map(Spot::gate)
    }

    /// As [`Spot::dials`].
    pub fn dials(&self, dial: &Arc<Dial>) -> Option<Error> {
        self.spot.as_ref()?.dials(dial)
    }

    /// Its caller was not there at the end, so whoever has the turn next does the checkin.
    /// A connection through a forward proxy was made ready for one request, and can hold what
    /// others wait for. Nobody else can use it, so it goes.
    pub fn hand_over(mut self, transport: Transport, end: Deadline) {
        match self.spot.take() {
            Some(spot) if matches!(transport.route, TransportRoute::Origin(_)) => {
                let number = self.pool.lost();
                spot.finish(transport, self, number, end);
            }
            spot => {
                discard(transport);
                drop(self);
                drop(spot);
            }
        }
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
            pending,
            slot,
            pool,
            key,
            route,
            home,
        } = self;
        let protocol = transport.route.protocol();
        let (entry, reservation) =
            session::spawn(slot, transport, Arc::clone(cfg), &home, Arc::clone(clock))?;
        let mut origins = pool.lock();
        let origin = origins.get_mut(&key).ok_or_else(|| Error::invariant())?;
        let waiting = origin.waiting(&route);
        let opened = entry.join(Arc::clone(&origin.idle_room), waiting, &pool.count);
        origin.connections.push(Connection {
            route,
            protocol,
            opened,
            entry,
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

    /// The number that the connection has.
    pub fn connection(&self) -> u64 {
        self.slot.id()
    }

    /// Whoever waits for this dial is given its failure too, unless that is only
    /// the end of the time that this request had, or may be: they have their own,
    /// and go on to dial one after the other. The same error, with the number of the
    /// connection, is returned for whoever's dial it was.
    pub fn failed(self, error: Error) -> Error {
        let error = error.of_dial(self.connection());
        report!(error.dial_failed());
        // Detach the failed gate first. All who have a spot there get this answer, even if
        // another dial begins or ends before they run. A later checkout gets a fresh gate.
        let mut waiting = Vec::new();
        if error.is_shared()
            && let Some(spot) = &self.spot
        {
            let mut origins = self.pool.lock();
            if let Some(origin) = origins.get_mut(&self.key) {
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
    pub fn new(cfg: &Config) -> Arc<Self> {
        Arc::new(Self {
            origins: Lock::default(),
            count: Arc::default(),
            slots: Slots::new(cfg.limits.connections),
            max_origins: cfg.limits.origins,
            max_connections_per_host: cfg.max_connections_per_host,
            max_idle: cfg.idle_pool.map_or(0, |p| p.max_per_host.get()),
            reuses: cfg.idle_pool.is_some(),
        })
    }

    /// The topology is whole after each statement under this, so a panic with it costs the
    /// one who panics and nobody else. A place, a slot and the count of a dial go back when
    /// the value is dropped that stands for them. No code of the caller's runs under it: the
    /// only wakes are those of a pump, which the executor of this client runs.
    fn lock(&self) -> MutexGuard<'_, Origins> {
        self.origins.lock()
    }

    /// The lock is held, so the order of the numbers is that of the events.
    fn number(&self, _: &mut MutexGuard<'_, Origins>) -> u64 {
        self.count.fetch_add(1, SeqCst)
    }

    /// The number of a loss that is found just now.
    pub fn lost(&self) -> u64 {
        self.count.fetch_add(1, SeqCst) + 1
    }

    /// The gate is for callers that may have to wait for each other's dial.
    /// If somebody is ahead there, this returns it. Otherwise it is one step
    /// from here to the claim of a slot, so a caller that evicts an origin
    /// gets the slot it freed.
    fn enter(
        self: &Arc<Self>,
        key: &Arc<url::Origin>,
        preferred: Protocol,
        route: Wanted,
        home: &Home,
        now: Instant,
        evicted: &mut Option<usize>,
    ) -> Result<Entered> {
        // Declared first, to be dropped without the lock.
        let mut waiter = None;
        let mut origins = self.lock();
        let number = self.number(&mut origins);
        if origins.len() >= self.max_origins && !origins.contains_key(key) {
            let victim = origins
                .iter()
                .filter(|(_, p)| p.evictable())
                .min_by_key(|(_, p)| p.last_checkout)
                .map(|(k, _)| Arc::clone(k))
                .ok_or_else(|| full(PoolLimit::Origins))?;
            // Dropping the connections makes room at once.
            let removed = origins.remove(&victim).ok_or_else(Error::invariant)?;
            *evicted = Some(removed.connections.len());
            for connection in removed.connections {
                connection.entry.retire(Retirement::EvictedForOriginLimit);
            }
        }
        let origin = origins
            .entry(Arc::clone(key))
            .or_insert_with(|| Origin::new(number, self.max_idle));
        origin.last_checkout = number;
        let fell_back = origin.fell_back(&route);
        origin.prune();
        // Only a dial for HTTP/2 is worth waiting for: its connection can take the
        // requests of several callers.
        let shares = self.reuses && preferred == Protocol::Http2 && !fell_back;
        let claim = if shares { Claim::Newcomer } else { Claim::Any };
        // A place can have come free since somebody had to dial for want of one.
        // Whoever can have it neither waits for that dial nor shares its failure.
        let mut place = origin.reserve(&route, now, claim);
        if shares && place.is_none() {
            // Only now, or a pump would offer places to a caller that waits for nothing,
            // and arm a timer for each. Until here nothing is kept for us: a connection
            // over the idle limit that comes free during the first look is gone, as if
            // we had come a moment later. From here on it is kept.
            let joined = waiter.insert(origin.waiting(&route.key).join(route.after));
            place = origin.reserve(&route, now, Claim::Waiter(joined));
        }
        if let Some(reservation) = place {
            return Ok(Entered::Ahead(Checkout::Reused(reservation)));
        }
        let Some(waiter) = waiter else {
            return self
                .take(key, &route, home, None, now, origins)
                .map(Entered::Ahead);
        };
        let spot = origin.gate(&route.key).join();
        // What is finished there may have to be dropped, which this lock is not held for.
        if !spot.claim() || spot.has_finished() || origin.worth_waiting(&route, &waiter) {
            return Ok(Entered::Behind(route, spot, waiter));
        }
        self.take(key, &route, home, Some(spot), now, origins)
            .map(Entered::Ahead)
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
                    Look::Mine => true,
                    Look::Waits => false,
                    Look::Failed(error) => {
                        // As in `enter`: that dial may not be needed any more. Nothing
                        // pins the origin behind a failed gate, so it can be gone.
                        let now = clock.now();
                        let reused = self
                            .lock()
                            .get(key)
                            .and_then(|o| o.reserve(route, now, Claim::Any));
                        return Poll::Ready(match reused {
                            Some(reservation) => Ok(Checkout::Reused(reservation)),
                            None => {
                                // Without a number no dial has failed: nobody is left to
                                // look after them.
                                let connection = error.dial();
                                if connection != 0 {
                                    report!(Event::HttpDialFailureReused { connection });
                                }
                                Err(error)
                            }
                        });
                    }
                };
                let now = clock.now();
                if mine {
                    waiter.lead();
                    own.sort_out(route.after, now);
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
                let origin = origins.get(key).ok_or_else(|| Error::invariant())?;
                if let Some(place) = origin.reserve(route, now, Claim::Waiter(&waiter)) {
                    return Poll::Ready(Ok(Checkout::Reused(place)));
                }
                // After a fallback nobody waits for anybody.
                if origin.fell_back(route) {
                    if waiter.resign() {
                        return Poll::Ready(self.take(key, route, home, None, now, origins));
                    }
                } else if mine {
                    if let Some((transport, mut ticket)) = own.take_over() {
                        drop(origins);
                        ticket.spot = spot.take();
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
                if mine {
                    let end = || Cutoff::after(Arc::clone(clock), OFFER_TIME).alarm();
                    if patience.get_or_insert_with(end).poll(cx).is_ready() {
                        over = true;
                        continue;
                    }
                    own.leave_open();
                } else {
                    own.attend(home, clock);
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
    /// that have been idle since before then and can be as dead. Zero takes any.
    pub async fn checkout(
        self: &Arc<Self>,
        key: &Arc<url::Origin>,
        preferred: Protocol,
        partition: RoutePartition,
        home: &Home,
        after: u64,
        deadline: &Cutoff,
    ) -> Result<Checkout> {
        let timeout = || Error::timeout(ConnectStage::Pool, deadline.end());
        // The clock is the caller's own code, so it is not asked with the
        // lock held.
        let now = deadline.clock().now();
        if deadline.end().passed(now) {
            return Err(timeout());
        }
        let mut evicted = None;
        let route = Wanted {
            key: RouteKey(partition, home.id()),
            after,
        };
        let entered = self.enter(key, preferred, route, home, now, &mut evicted);
        if let Some(connections) = evicted {
            report!(Event::HttpOriginEvicted { connections });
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
    /// `origins` comes after `spot`, to be dropped before it: letting go of
    /// the turn wakes a caller, whose waker can run any code. Whoever waited for places has
    /// resigned from that before, so no offer to it is left to hide one from that caller.
    fn take(
        self: &Arc<Self>,
        key: &Arc<url::Origin>,
        route: &Wanted,
        home: &Home,
        spot: Option<Spot>,
        now: Instant,
        mut origins: MutexGuard<'_, Origins>,
    ) -> Result<Checkout> {
        let origin = origins.get_mut(key).ok_or_else(|| Error::invariant())?;
        origin.prune();
        if let Some(reservation) = origin.reserve(route, now, Claim::Any) {
            return Ok(Checkout::Reused(reservation));
        }
        if origin.connections.len() + origin.dialing() >= self.max_connections_per_host
            && !origin.evict(Retirement::EvictedForHost)
        {
            return Err(full(PoolLimit::ConnectionsPerHost));
        }
        let pending = Arc::clone(&origin.pending);
        // Every slot that is on its way back is good for one waiting caller.
        // If they are all spoken for, an eviction sends another one back.
        let slot = loop {
            if let Some(slot) = self.slots.claim() {
                break slot;
            }
            if !origins
                .values_mut()
                .any(|origin| origin.evict(Retirement::EvictedForClient))
            {
                return Err(full(PoolLimit::Connections));
            }
        };
        drop(origins);
        let ticket = DialTicket {
            pool: Arc::clone(self),
            key: Arc::clone(key),
            route: route.key.clone(),
            home: home.clone(),
            pending,
            slot,
            spot,
        };
        Ok(Checkout::Dial(ticket))
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use RoutePartition::{Path, Shared};
    use futures_lite::future::poll_once;

    fn key(host: &str) -> Arc<url::Origin> {
        Arc::new(Url::parse(&format!("https://{host}/")).unwrap().origin())
    }

    fn settings(cfg: &Config) -> Arc<Settings> {
        Arc::new(Settings::new(cfg.clone()).unwrap())
    }
    fn home() -> Home {
        Home::current(Driver::Tokio).unwrap()
    }
    /// With the slot too, which the dial would wait for.
    async fn granted(checkout: impl Future<Output = Result<Checkout>>) -> Result<Checkout> {
        let checkout = checkout.await?;
        if let Checkout::Dial(ticket) = &checkout {
            ticket.slot().await;
        }
        Ok(checkout)
    }
    fn deadline() -> Cutoff {
        Cutoff::after(Driver::Tokio.clock(), Duration::from_secs(1))
    }

    #[tokio::test]
    async fn checkout_observes_idle_expiry_before_the_pump_runs() {
        use tokio_util::compat::TokioAsyncReadCompatExt;

        let cfg = Config {
            max_connections_per_host: 1,
            ..Config::default()
        };
        let timeout = cfg.idle_pool.unwrap().timeout.get();
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let clock = straumr_test_support::HandClock::new();
        let end = Cutoff::after(clock.handle(), Duration::MAX);
        let checkout = || pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end);
        let Checkout::Dial(ticket) = checkout().await.unwrap() else {
            panic!()
        };
        let (io, _peer) = tokio::io::duplex(4096);
        let transport = Transport::origin(io.compat(), Protocol::Http1);
        drop(
            ticket
                .connected(transport, &settings(&cfg), end.clock())
                .unwrap(),
        );
        tokio::task::yield_now().await;
        assert!(clock.waits(timeout));
        clock.slip(timeout);
        assert!(matches!(checkout().await, Ok(Checkout::Dial(_))));
    }

    /// Its pump once woke every second to look at the time. Now it waits for the end of
    /// its idle time alone, and time that passes before that costs nothing.
    #[tokio::test]
    async fn an_idle_connection_arms_no_new_timer() {
        use tokio_util::compat::TokioAsyncReadCompatExt;

        let cfg = Config::default();
        let timeout = cfg.idle_pool.unwrap().timeout.get();
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let clock = straumr_test_support::HandClock::new();
        let end = Cutoff::after(clock.handle(), Duration::MAX);
        let checkout = || pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end);
        let Checkout::Dial(ticket) = checkout().await.unwrap() else {
            panic!()
        };
        let (io, _peer) = tokio::io::duplex(4096);
        let transport = Transport::origin(io.compat(), Protocol::Http1);
        let used = ticket.connected(transport, &settings(&cfg), end.clock());
        drop(used.unwrap());
        let settle = async || {
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        };
        settle().await;
        assert!(clock.waits(timeout));
        let (made, step) = (clock.made(), Duration::from_millis(1100));
        for steps in 1..=3 {
            clock.advance(step);
            settle().await;
            assert_eq!(clock.made(), made, "after {steps} steps");
            assert!(clock.waits(timeout - step * steps));
        }
        assert!(matches!(checkout().await, Ok(Checkout::Reused(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_limit_retires_excess_without_another_checkout() {
        use tokio::io::AsyncReadExt;
        use tokio_util::compat::TokioAsyncReadCompatExt;

        let cfg = Config {
            idle_pool: Some(IdlePool {
                timeout: NonZeroDuration::new(Duration::MAX).unwrap(),
                max_per_host: NonZeroUsize::new(1).unwrap(),
            }),
            ..Config::default()
        };
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let mut connections = Vec::new();
        for path in ["/a", "/b"] {
            let route = Path(path.into());
            let Checkout::Dial(ticket) = pool
                .checkout(&a, Protocol::Http1, route, &home, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            let (io, peer) = tokio::io::duplex(4096);
            let transport = Transport::origin(io.compat(), Protocol::Http1);
            let held = ticket
                .connected(transport, &settings(&cfg), end.clock())
                .unwrap();
            connections.push((held, peer));
        }
        let (first, mut one) = connections.remove(0);
        let (second, mut two) = connections.remove(0);
        tokio::task::yield_now().await;
        drop(first);
        drop(second);
        tokio::task::yield_now().await;
        let mut buf = [0];
        assert!(poll_once(one.read(&mut buf)).await.is_none());
        assert_eq!(
            poll_once(two.read(&mut buf)).await.transpose().unwrap(),
            Some(0)
        );
    }

    #[tokio::test]
    async fn pending_dial_counts_against_host_and_global_limits_until_cancelled() {
        let mut cfg = Config {
            max_connections_per_host: 1,
            ..Config::default()
        };
        cfg.limits.connections = 1;
        let pool = Pool::new(&cfg);
        let (a, b) = (key("a.test"), key("b.test"));
        let home = home();
        let end = deadline();
        let dial = pool
            .checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
            .await
            .unwrap();
        for (k, limit) in [
            (&a, PoolLimit::ConnectionsPerHost),
            (&b, PoolLimit::Connections),
        ] {
            assert_eq!(
                pool.checkout(k, Protocol::Http1, Shared, &home, 0, &end)
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                ErrorKind::PoolFull(limit)
            );
        }
        drop(dial);
        assert!(matches!(
            pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
                .await,
            Ok(Checkout::Dial(..))
        ));
    }

    #[tokio::test]
    async fn origin_limit_evicts_only_the_oldest_eligible_origin() {
        let mut cfg = Config::default();
        cfg.limits.origins = 2;
        let pool = Pool::new(&cfg);
        let (a, b, c) = (key("a.test"), key("b.test"), key("c.test"));
        let home = home();
        let end = deadline();
        let first = pool
            .checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
            .await
            .unwrap();
        let second = pool
            .checkout(&b, Protocol::Http1, Shared, &home, 0, &end)
            .await
            .unwrap();
        assert_eq!(
            pool.checkout(&c, Protocol::Http1, Shared, &home, 0, &end)
                .await
                .err()
                .unwrap()
                .kind(),
            ErrorKind::PoolFull(PoolLimit::Origins)
        );
        drop((first, second));
        drop(
            pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
                .await
                .unwrap(),
        );
        drop(
            pool.checkout(&c, Protocol::Http1, Shared, &home, 0, &end)
                .await
                .unwrap(),
        );
        let origins = pool.lock();
        assert!(origins.contains_key(&a) && origins.contains_key(&c));
        assert!(!origins.contains_key(&b));
    }

    /// The time stands still, so all of it happens at one instant.
    #[tokio::test(start_paused = true)]
    async fn h2_waiters_share_only_overlapping_failures_in_their_partition() {
        let cfg = Config::default();
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let path = || Path("/a".into());
        let Checkout::Dial(ticket) = pool
            .checkout(&a, Protocol::Http2, path(), &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let mut waiter = std::pin::pin!(pool.checkout(&a, Protocol::Http2, path(), &home, 0, &end));
        assert!(poll_once(&mut waiter).await.is_none());
        let expired = end.within(Duration::ZERO);
        assert_eq!(
            pool.checkout(&a, Protocol::Http2, path(), &home, 0, &expired)
                .await
                .err()
                .unwrap()
                .kind(),
            ErrorKind::ConnectTimeout
        );
        ticket.failed(Error::new(ErrorKind::Connect));
        assert_eq!(waiter.await.err().unwrap().kind(), ErrorKind::Connect);
        assert!(matches!(
            pool.checkout(&a, Protocol::Http2, Path("/b".into()), &home, 0, &end)
                .await,
            Ok(Checkout::Dial(..))
        ));
        assert!(matches!(
            pool.checkout(&a, Protocol::Http2, path(), &home, 0, &end)
                .await,
            Ok(Checkout::Dial(..))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn h2_waiters_keep_the_failure_of_their_own_dial() {
        let pool = Pool::new(&Config::default());
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout =
            |path: &str| pool.checkout(&a, Protocol::Http2, Path(path.into()), &home, 0, &end);
        let Checkout::Dial(first) = checkout("/a").await.unwrap() else {
            panic!()
        };
        let mut same = std::pin::pin!(checkout("/a"));
        assert!(poll_once(&mut same).await.is_none());
        // These routes cannot share a connection, so neither waits for
        // the other. Let both fail before the waiter runs.
        let Checkout::Dial(second) = checkout("/b").await.unwrap() else {
            panic!()
        };
        first.failed(Error::new(ErrorKind::Connect));
        second.failed(Error::new(ErrorKind::Proxy));
        // Even a fresh dial of the same route cannot hold up the answer.
        let again = checkout("/a").await.unwrap();
        assert!(matches!(again, Checkout::Dial(_)));
        assert_eq!(same.await.err().unwrap().kind(), ErrorKind::Connect);
    }

    #[tokio::test]
    async fn an_http1_fallback_does_not_split_a_dial_on_another_route() {
        let cfg = Config::default();
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout =
            |path: &str| pool.checkout(&a, Protocol::Http2, Path(path.into()), &home, 0, &end);
        let Checkout::Dial(first) = checkout("/a").await.unwrap() else {
            panic!()
        };
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
        let held = first
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let Checkout::Dial(next) = checkout("/b").await.unwrap() else {
            panic!()
        };
        let mut waiter = std::pin::pin!(checkout("/b"));
        assert!(poll_once(&mut waiter).await.is_none());
        next.failed(Error::new(ErrorKind::Connect));
        assert_eq!(waiter.await.err().unwrap().kind(), ErrorKind::Connect);
        drop(held);
    }

    /// Each HTTP/1 connection serves one caller. Those who waited for a dial that
    /// led to one, and whoever comes after them, do not wait for each other.
    #[tokio::test]
    async fn after_an_http1_fallback_everybody_dials_at_once() {
        let cfg = Config::default();
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
        let Checkout::Dial(first) = checkout().await.unwrap() else {
            panic!()
        };
        let mut waiters = [(); 2].map(|()| checkout());
        for waiter in &mut waiters {
            assert!(poll_once(waiter).await.is_none());
        }
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
        let held = first
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let mut dials = Vec::new();
        for caller in waiters.into_iter().chain([checkout()]) {
            let dial = poll_once(caller).await;
            assert!(matches!(dial, Some(Ok(Checkout::Dial(_)))));
            dials.push(dial);
        }
        drop((dials, held));
    }

    /// The first of them is not polled, and the turn is not needed any more.
    #[tokio::test(start_paused = true)]
    async fn after_an_http1_fallback_nobody_waits_for_a_turn() {
        let cfg = Config::default();
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
        let Checkout::Dial(first) = checkout().await.unwrap() else {
            panic!()
        };
        let mut parked = checkout();
        assert!(poll_once(&mut parked).await.is_none());
        let waiter = tokio::spawn({
            let (pool, a, home, end) =
                (Arc::clone(&pool), Arc::clone(&a), home.clone(), end.clone());
            async move {
                pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
                    .await
            }
        });
        tokio::task::yield_now().await;
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
        let begun = tokio::time::Instant::now();
        let _held = first
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let dial = waiter.await.unwrap();
        assert!(matches!(dial, Ok(Checkout::Dial(_))));
        assert_eq!(begun.elapsed(), Duration::ZERO);
    }

    /// It is offered nothing then, and no pump arms a timer for an offer that nobody
    /// needs. The pump can run on another thread, during the checkout.
    #[tokio::test]
    async fn who_finds_a_place_at_once_never_waits() {
        let cfg = Config::default();
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = || pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end);
        let Checkout::Dial(first) = checkout().await.unwrap() else {
            panic!()
        };
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
        let _held = first
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let route = RouteKey(Shared, home.id());
        let waiting = pool.lock().get_mut(&a).unwrap().waiting(&route);
        let before = waiting.joined();
        assert!(matches!(checkout().await, Ok(Checkout::Reused(_))));
        assert_eq!(waiting.joined(), before);
    }

    /// Somebody has to dial for want of a place. One that comes free then is
    /// there for all others, whatever becomes of that dial. The one that is first
    /// is not polled here, and costs the next no more than a moment.
    #[tokio::test(start_paused = true)]
    async fn a_place_that_comes_free_is_used_beside_a_dial() {
        let mut cfg = Config::default();
        cfg.limits.h2_streams = 1;
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
        let Checkout::Dial(first) = checkout().await.unwrap() else {
            panic!()
        };
        let (io, _peer) = tokio::io::duplex(4096);
        let transport = Transport::origin(
            tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
            Protocol::Http2,
        );
        let held = first
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let Checkout::Dial(second) = checkout().await.unwrap() else {
            panic!()
        };
        let mut waiter = checkout();
        assert!(poll_once(&mut waiter).await.is_none());
        drop(held);
        let mut next = checkout();
        assert!(poll_once(&mut next).await.is_none(), "it is offered");
        let asked = tokio::time::Instant::now();
        let next = next.await;
        assert!(matches!(next, Ok(Checkout::Reused(_))));
        assert!(asked.elapsed() < OFFER_TIME * 2);
        drop(next);
        second.failed(Error::new(ErrorKind::Connect));
        assert!(matches!(waiter.await, Ok(Checkout::Reused(_))));
    }

    /// Each caller goes again as soon as it is done, before anybody whom that
    /// woke has run. The dial that they wait behind hangs, or is given up again and
    /// again, and then the gate is open for a moment.
    #[tokio::test(start_paused = true)]
    async fn callers_that_come_back_take_turns_with_those_that_wait() {
        const CALLERS: usize = 8;
        const TURNS: usize = 20;
        for given_up in [false, true] {
            let mut cfg = Config {
                max_connections_per_host: 2,
                ..Config::default()
            };
            cfg.limits.h2_streams = 2;
            let pool = Pool::new(&cfg);
            let a = key("a.test");
            let home = home();
            let end = Cutoff::after(Driver::Tokio.clock(), Duration::MAX);
            let Checkout::Dial(first) = pool
                .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            let (io, _peer) = tokio::io::duplex(4096);
            let transport = Transport::origin(
                tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
                Protocol::Http2,
            );
            let held = first
                .connected(transport, &settings(&cfg), end.clock())
                .unwrap();
            let Checkout::Reused(other) = pool
                .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            let Checkout::Dial(stalled) = pool
                .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            let done = Arc::new([const { AtomicUsize::new(0) }; CALLERS]);
            let mut callers = tokio::task::JoinSet::new();
            for i in 0..CALLERS {
                let (pool, a, end) = (Arc::clone(&pool), Arc::clone(&a), end.clone());
                let (home, done) = (home.clone(), Arc::clone(&done));
                callers.spawn(async move {
                    loop {
                        let place = pool
                            .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
                            .await;
                        let place = match place.unwrap() {
                            Checkout::Reused(place) => place,
                            Checkout::Dialed(..) => panic!("nobody left one"),
                            Checkout::Dial(ticket) => {
                                assert!(given_up);
                                tokio::time::sleep(Duration::from_millis(3)).await;
                                drop(ticket);
                                tokio::time::sleep(Duration::from_millis(1)).await;
                                continue;
                            }
                        };
                        tokio::time::sleep(Duration::from_millis(1)).await;
                        done[i].fetch_add(1, SeqCst);
                        drop(place);
                    }
                });
            }
            tokio::task::yield_now().await;
            let begun = tokio::time::Instant::now();
            let stalled = (!given_up).then_some(stalled);
            drop((held, other));
            while done.iter().any(|n| n.load(SeqCst) < TURNS) {
                if let Some(ended) = callers.try_join_next() {
                    ended.unwrap();
                    unreachable!("they go on for ever");
                }
                let turns = done.each_ref().map(|n| n.load(SeqCst));
                assert!(begun.elapsed() < Duration::from_secs(1), "{turns:?}");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let turns = done.each_ref().map(|n| n.load(SeqCst));
            let most = turns.iter().max().unwrap();
            // Who dials has no turn meanwhile.
            let more = if given_up { TURNS } else { 2 };
            assert!(*most <= TURNS + more, "{turns:?}");
            // While the dial still hangs, or they would get to make one.
            callers.abort_all();
            while let Some(ended) = callers.join_next().await {
                let error = ended.unwrap_err();
                assert!(error.is_cancelled(), "{error}");
            }
            drop(stalled);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn h2_waiters_wake_as_places_come_free_during_a_dial() {
        let mut cfg = Config::default();
        cfg.limits.h2_streams = 1;
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
        let Checkout::Dial(first) = checkout().await.unwrap() else {
            panic!()
        };
        // Both waiters join before the first connection even exists.
        let mut next = checkout();
        let mut other = checkout();
        assert!(poll_once(&mut next).await.is_none());
        assert!(poll_once(&mut other).await.is_none());
        let (io, _peer) = tokio::io::duplex(4096);
        let transport = Transport::origin(
            tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
            Protocol::Http2,
        );
        let held = first
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let Checkout::Dial(stalled) = next.await.unwrap() else {
            panic!()
        };
        let mut waiter = checkout();
        assert!(poll_once(&mut waiter).await.is_none());
        assert!(poll_once(&mut other).await.is_none());
        // Release from a separate task so success requires a wake.
        tokio::spawn(async move { drop(held) });
        let Checkout::Reused(held) = waiter.await.unwrap() else {
            panic!()
        };
        assert!(poll_once(&mut other).await.is_none());
        tokio::spawn(async move { drop(held) });
        assert!(matches!(other.await, Ok(Checkout::Reused(_))));
        drop(stalled);
    }

    /// Who comes back from a lost connection shares the next one with others who do,
    /// and is woken for a place there while a further dial hangs. Places on connections
    /// from before are for the rest.
    #[tokio::test(start_paused = true)]
    async fn a_second_attempt_waits_only_for_connections_after_the_loss() {
        for protocol in [Protocol::Http1, Protocol::Http2] {
            let mut cfg = Config::default();
            cfg.limits.h2_streams = 1;
            let pool = Pool::new(&cfg);
            let a = key("a.test");
            let home = home();
            let end = deadline();
            let checkout =
                |after| Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, after, &end));
            let mut peers = Vec::new();
            let mut connected = |dial, protocol| {
                let Checkout::Dial(ticket) = dial else {
                    panic!()
                };
                let (io, peer) = tokio::io::duplex(4096);
                peers.push(peer);
                let io = tokio_util::compat::TokioAsyncReadCompatExt::compat(io);
                let transport = Transport::origin(io, protocol);
                ticket
                    .connected(transport, &settings(&cfg), end.clock())
                    .unwrap()
            };
            // It lies idle, and its protocol says nothing of what comes later.
            let old = connected(checkout(0).await.unwrap(), protocol);
            drop(old);
            let after = pool.lost();
            let mut first = checkout(after);
            let dial = poll_once(&mut first).await.expect("nothing to wait for");
            let mut second = checkout(after);
            assert!(poll_once(&mut second).await.is_none());
            let held = connected(dial.unwrap(), Protocol::Http2);
            // There is no place for it, so it dials, and that hangs.
            let stalled = second.await.unwrap();
            assert!(matches!(stalled, Checkout::Dial(_)));
            let mut third = checkout(after);
            assert!(poll_once(&mut third).await.is_none());
            let Checkout::Reused(before) = checkout(0).await.unwrap() else {
                panic!()
            };
            tokio::spawn(async move { drop(before) });
            tokio::time::sleep(OFFER_TIME / 2).await;
            assert!(poll_once(&mut third).await.is_none());
            tokio::spawn(async move { drop(held) });
            assert!(matches!(third.await, Ok(Checkout::Reused(_))));
        }
    }

    /// Another route holds the only idle permit, a connection of this one is in
    /// use, and somebody dials a second.
    #[tokio::test(start_paused = true)]
    async fn a_connection_over_the_idle_limit_stays_for_callers_that_wait() {
        #[derive(Clone, Copy, PartialEq)]
        enum Then {
            Takes,
            GateOpens,
            DialFails,
            GivesUp,
            TimesOut,
        }
        use Then::*;
        for then in [Takes, GateOpens, DialFails, GivesUp, TimesOut] {
            let mut cfg = Config {
                idle_pool: Some(IdlePool {
                    timeout: NonZeroDuration::new(Duration::MAX).unwrap(),
                    max_per_host: NonZeroUsize::new(1).unwrap(),
                }),
                ..Config::default()
            };
            cfg.limits.h2_streams = 1;
            let pool = Pool::new(&cfg);
            let a = key("a.test");
            let home = home();
            let end = deadline();
            let checkout = |path: &str| {
                Box::pin(pool.checkout(&a, Protocol::Http2, Path(path.into()), &home, 0, &end))
            };
            let mut held = Vec::new();
            let mut peers = Vec::new();
            for path in ["/idle", "/b"] {
                let Checkout::Dial(ticket) = checkout(path).await.unwrap() else {
                    panic!()
                };
                let (io, peer) = tokio::io::duplex(4096);
                let transport = Transport::origin(
                    tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
                    Protocol::Http2,
                );
                held.push(
                    ticket
                        .connected(transport, &settings(&cfg), end.clock())
                        .unwrap(),
                );
                peers.push(peer);
            }
            let used = held.pop().unwrap();
            drop(held);
            let Checkout::Dial(stalled) = checkout("/b").await.unwrap() else {
                panic!()
            };
            let mut waiter = checkout("/b");
            assert!(poll_once(&mut waiter).await.is_none());
            let open = || {
                let origins = pool.lock();
                let connections = &origins.values().next().unwrap().connections;
                connections.iter().filter(|c| !c.entry.leaving()).count()
            };
            // Release from a separate task so success requires a wake.
            let release = async move { drop(used) };
            let mut stalled = Some(stalled);
            let taken = match then {
                Takes => {
                    tokio::spawn(release);
                    waiter.await
                }
                GateOpens => {
                    release.await;
                    drop(stalled.take());
                    waiter.await
                }
                DialFails => {
                    release.await;
                    let error = Error::new(ErrorKind::Connect);
                    stalled.take().unwrap().failed(error);
                    waiter.await
                }
                GivesUp | TimesOut => {
                    release.await;
                    assert_eq!(open(), 2, "it stays while somebody waits");
                    if then == TimesOut {
                        tokio::time::advance(Duration::from_secs(2)).await;
                    }
                    drop(waiter);
                    assert_eq!(open(), 1, "nobody needs it any more");
                    continue;
                }
            };
            assert!(matches!(taken, Ok(Checkout::Reused(_))));
            assert_eq!(open(), 2);
            drop(taken);
            assert_eq!(open(), 1);
        }
    }

    /// Callers can wait before there is a connection. The one that is dialed
    /// then can be free again before any of them has looked.
    #[tokio::test]
    async fn a_new_connection_over_the_idle_limit_knows_who_waits() {
        let cfg = Config {
            idle_pool: Some(IdlePool {
                timeout: NonZeroDuration::new(Duration::MAX).unwrap(),
                max_per_host: NonZeroUsize::new(1).unwrap(),
            }),
            ..Config::default()
        };
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = |path: &str| {
            Box::pin(pool.checkout(&a, Protocol::Http2, Path(path.into()), &home, 0, &end))
        };
        let connected = |dial| {
            let Checkout::Dial(ticket) = dial else {
                panic!()
            };
            let transport =
                Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
            ticket
                .connected(transport, &settings(&cfg), end.clock())
                .unwrap()
        };
        drop(connected(checkout("/idle").await.unwrap()));
        let dial = checkout("/b").await.unwrap();
        let mut waiter = checkout("/b");
        assert!(poll_once(&mut waiter).await.is_none());
        drop(connected(dial));
        assert!(matches!(
            poll_once(waiter).await,
            Some(Ok(Checkout::Reused(_)))
        ));
    }

    #[tokio::test]
    async fn h2_waiter_uses_checked_in_capacity() {
        let cfg = Config {
            max_connections_per_host: 1,
            ..Config::default()
        };
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let Checkout::Dial(ticket) = pool
            .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let mut waiter = std::pin::pin!(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
        assert!(poll_once(&mut waiter).await.is_none());
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
        let reservation = ticket
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        assert!(matches!(waiter.await, Ok(Checkout::Reused(_))));
        drop(reservation);
    }

    /// No other request can use its connection, so nobody waits for the dial of
    /// another or is told of its failure. The limits hold all the same.
    /// Nobody waits for a dial that was to bring HTTP/1. If a connector returns HTTP/2 all
    /// the same, that connection is shared like any other.
    #[tokio::test]
    async fn an_unasked_h2_connection_is_shared_but_its_dial_is_not() {
        let cfg = Config::default();
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = || Box::pin(pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end));
        let Checkout::Dial(first) = checkout().await.unwrap() else {
            panic!()
        };
        let second = poll_once(checkout()).await.expect("waits for a dial");
        assert!(matches!(second, Ok(Checkout::Dial(_))));
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
        let held = first.connected(transport, &settings(&cfg), end.clock());
        let _held = held.unwrap();
        assert!(matches!(checkout().await, Ok(Checkout::Reused(_))));
    }

    #[tokio::test]
    async fn h2_requests_dial_at_once_when_reuse_is_disabled() {
        let cfg = Config {
            max_connections_per_host: 2,
            idle_pool: None,
            ..Config::default()
        };
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
        let Checkout::Dial(first) = checkout().await.unwrap() else {
            panic!()
        };
        let second = poll_once(checkout()).await;
        assert!(matches!(second, Some(Ok(Checkout::Dial(_)))));
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
        let held = first
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let third = poll_once(checkout()).await.expect("nothing to wait for");
        assert_eq!(
            third.err().unwrap().kind(),
            ErrorKind::PoolFull(PoolLimit::ConnectionsPerHost)
        );
        drop((second, held));
    }

    #[test]
    fn a_parked_runtime_cannot_hold_up_another_runtimes_dial() {
        let pool = Pool::new(&Config::default());
        let a = key("a.test");
        let [one, two] = [(); 2].map(|()| {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
        });
        let (here, end) = one.block_on(async { (home(), deadline()) });
        let first = one
            .block_on(pool.checkout(&a, Protocol::Http2, Shared, &here, 0, &end))
            .unwrap();
        two.block_on(async {
            let there = home();
            let end = deadline();
            let other =
                poll_once(pool.checkout(&a, Protocol::Http2, Shared, &there, 0, &end)).await;
            assert!(matches!(other, Some(Ok(Checkout::Dial(_)))));
        });
        drop(first);
    }

    /// A connection stays with the runtime that runs it, and gives way there
    /// like any other when its room is needed.
    #[test]
    fn a_connection_is_not_shared_between_runtimes() {
        let mut cfg = Config::default();
        cfg.limits.connections = 1;
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let [one, two] = [(); 2].map(|()| {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
        });
        let ((here, end), (there, late)) = (
            one.block_on(async { (home(), deadline()) }),
            two.block_on(async { (home(), deadline()) }),
        );
        one.block_on(async {
            let Checkout::Dial(ticket) = pool
                .checkout(&a, Protocol::Http1, Shared, &here, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            let transport =
                Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
            let connected = ticket.connected(transport, &settings(&cfg), end.clock());
            drop(connected.unwrap());
        });
        let mut other = std::pin::pin!(granted(pool.checkout(
            &a,
            Protocol::Http1,
            Shared,
            &there,
            0,
            &late
        )));
        two.block_on(async {
            // Not reused. It was evicted, and its slot is not back yet.
            assert!(poll_once(&mut other).await.is_none());
        });
        one.block_on(tokio::task::yield_now());
        two.block_on(async {
            assert!(matches!(other.await, Ok(Checkout::Dial(..))));
        });
    }

    /// Two callers after one eviction: the first gets the slot, and the other
    /// learns at once that there is none.
    #[tokio::test]
    async fn a_slot_goes_to_the_caller_that_made_room_for_it() {
        // With room for one origin it is that which is evicted.
        for origins in [3, 1] {
            let mut cfg = Config::default();
            cfg.limits.connections = 1;
            cfg.limits.origins = origins;
            let pool = Pool::new(&cfg);
            let (a, b) = (key("a.test"), key("b.test"));
            let c = if origins == 1 { &b } else { &key("c.test") };
            let home = home();
            let end = deadline();
            let Checkout::Dial(ticket) = pool
                .checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            let transport =
                Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
            let connected = ticket.connected(transport, &settings(&cfg), end.clock());
            drop(connected.unwrap());
            let mut first = std::pin::pin!(granted(pool.checkout(
                &b,
                Protocol::Http1,
                Shared,
                &home,
                0,
                &end
            )));
            assert!(poll_once(&mut first).await.is_none());
            for gone in [false, true] {
                if gone {
                    // The evicted connection's pump runs and returns the slot.
                    tokio::task::yield_now().await;
                }
                let second =
                    poll_once(pool.checkout(c, Protocol::Http1, Shared, &home, 0, &end)).await;
                let refused = second.expect("a wait nothing can end").err();
                assert_eq!(
                    refused.unwrap().kind(),
                    ErrorKind::PoolFull(PoolLimit::Connections)
                );
            }
            assert!(matches!(first.await, Ok(Checkout::Dial(..))));
        }
    }

    /// A caller that waits behind the gate can go on as soon as that opens.
    #[tokio::test]
    async fn a_cancelled_dial_gives_up_its_slot_before_the_gate() {
        struct Behind {
            slots: Arc<Slots>,
            room: std::sync::OnceLock<bool>,
        }
        impl std::task::Wake for Behind {
            fn wake(self: Arc<Self>) {
                self.room.get_or_init(|| self.slots.claim().is_some());
            }
        }
        let mut cfg = Config::default();
        cfg.limits.connections = 1;
        let pool = Pool::new(&cfg);
        let (a, b) = (key("a.test"), key("b.test"));
        let home = home();
        let end = deadline();
        let Checkout::Dial(ticket) = pool
            .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
        let connected = ticket.connected(transport, &settings(&cfg), end.clock());
        drop(connected.unwrap());
        let mut first = Box::pin(granted(pool.checkout(
            &b,
            Protocol::Http2,
            Shared,
            &home,
            0,
            &end,
        )));
        assert!(poll_once(&mut first).await.is_none(), "waits for the slot");
        let behind = Arc::new(Behind {
            slots: Arc::clone(&pool.slots),
            room: std::sync::OnceLock::new(),
        });
        let mut second = Box::pin(pool.checkout(&b, Protocol::Http2, Shared, &home, 0, &end));
        let waker = Arc::clone(&behind).into();
        let polled = second.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending(), "waits for the gate");
        drop(first);
        assert_eq!(behind.room.get(), Some(&true));
        assert!(matches!(second.await, Ok(Checkout::Dial(..))));
    }

    /// The caller whose dial it was hears nothing of it, and the one behind has its turn.
    #[tokio::test]
    async fn a_waker_that_panics_at_the_gate_keeps_nobody_out() {
        #[derive(Default)]
        struct Woken(std::sync::atomic::AtomicBool);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, SeqCst);
            }
        }
        let pool = Pool::new(&Config::default());
        let (a, home, end) = (key("a.test"), home(), deadline());
        let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
        let dial = checkout().await.unwrap();
        let (mut second, mut third) = (checkout(), checkout());
        let (waker, worst) = crate::testing::Worst::new();
        let polled = second.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        straumr_base::panics::discard(waker);
        let woken = Arc::new(Woken::default());
        let waker = Arc::clone(&woken).into();
        let mut cx = Context::from_waker(&waker);
        assert!(third.as_mut().poll(&mut cx).is_pending());
        drop(dial);
        assert_eq!(worst.counts().0, 1);
        assert!(!woken.0.load(SeqCst), "one at a time");
        drop(second);
        assert_eq!(worst.counts(), (1, 1));
        assert!(woken.0.load(SeqCst));
        let polled = third.as_mut().poll(&mut cx);
        assert!(matches!(polled, Poll::Ready(Ok(Checkout::Dial(_)))));
    }

    #[tokio::test]
    async fn a_panic_with_the_pool_costs_nobody_else_a_connection() {
        let mut cfg = Config::default();
        cfg.limits.connections = 1;
        let pool = Pool::new(&cfg);
        let (a, home, end) = (key("a.test"), home(), deadline());
        let checkout = || pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end);
        let Checkout::Dial(ticket) = checkout().await.unwrap() else {
            panic!()
        };
        let panics = std::panic::AssertUnwindSafe(|| {
            let _origins = pool.lock();
            panic!("with the lock");
        });
        assert!(std::panic::catch_unwind(panics).is_err());
        // It cleans up after itself, and its place is there for the next.
        ticket.failed(Error::new(ErrorKind::Connect));
        assert!(matches!(checkout().await, Ok(Checkout::Dial(_))));
    }

    /// A connector's error can hold anything, also something that sends a
    /// request to the same origin when it is dropped.
    #[tokio::test]
    async fn a_dial_error_drops_with_the_gate_open_as_soon_as_nobody_waits() {
        struct Late {
            pool: Arc<Pool>,
            key: Arc<url::Origin>,
            open: Arc<std::sync::OnceLock<bool>>,
        }
        impl std::fmt::Debug for Late {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("Late")
            }
        }
        impl std::fmt::Display for Late {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("late")
            }
        }
        impl std::error::Error for Late {}
        impl Drop for Late {
            fn drop(&mut self) {
                // The topology lock, the gate and the only slot must
                // all be free before the connector's error is dropped.
                self.open.get_or_init(|| {
                    if self.pool.origins.try_lock().is_none() {
                        return false;
                    }
                    let home = home();
                    let route = Wanted { key: RouteKey(Shared, home.id()), after: 0 };
                    let entered = self.pool.enter(&self.key, Protocol::Http2, route, &home, Instant::now(), &mut None);
                    matches!(entered, Ok(Entered::Ahead(Checkout::Dial(ticket))) if ticket.slot.granted())
                });
            }
        }
        for replaced in [true, false] {
            let mut cfg = Config::default();
            cfg.limits.origins = 1;
            cfg.limits.connections = 1;
            let pool = Pool::new(&cfg);
            let late = |key, open| Late {
                pool: Arc::clone(&pool),
                key,
                open,
            };
            let (a, b) = (key("a.test"), key("b.test"));
            let home = home();
            let end = deadline();
            let open = Arc::default();
            let next = if replaced { &a } else { &b };
            let Checkout::Dial(ticket) = pool
                .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            let error =
                Error::with_source(ErrorKind::Connect, late(Arc::clone(&a), Arc::clone(&open)));
            let mut waiter = Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
            assert!(poll_once(&mut waiter).await.is_none());
            ticket.failed(error);
            assert!(open.get().is_none(), "the waiter still needs the error");
            let shared = waiter.await.err().unwrap();
            assert_eq!(shared.kind(), ErrorKind::Connect);
            drop(shared);
            // No subsequent failure or eviction should be needed to free it.
            assert_eq!(open.get(), Some(&true));
            let Checkout::Dial(ticket) = pool
                .checkout(next, Protocol::Http2, Shared, &home, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            // Without a waiter the error must also outlive the gate.
            let open = Arc::default();
            let late = late(Arc::clone(next), Arc::clone(&open));
            ticket.failed(Error::with_source(ErrorKind::Connect, late));
            assert_eq!(open.get(), Some(&true));
        }
    }

    // A current-thread runtime keeps the in-memory pump parked until this
    // task yields. It will release its permit as soon as eviction wakes it.
    #[tokio::test]
    async fn checkin_reuses_only_matching_partitions_and_releases_idle_capacity() {
        for (origins, per_host, same_host) in [(1, 1, false), (2, 1, true), (2, 2, false)] {
            let mut cfg = Config {
                max_connections_per_host: per_host,
                ..Config::default()
            };
            cfg.limits.origins = origins;
            cfg.limits.connections = 1;
            let pool = Pool::new(&cfg);
            let (a, b) = (key("a.test"), key("b.test"));
            let home = home();
            let end = deadline();
            let path = || Path("/a".into());
            let Checkout::Dial(ticket) = pool
                .checkout(&a, Protocol::Http1, path(), &home, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            let transport =
                Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
            let reservation = ticket
                .connected(transport, &settings(&cfg), end.clock())
                .unwrap();
            let other = if same_host { &a } else { &b };
            let err = pool
                .checkout(other, Protocol::Http1, Shared, &home, 0, &end)
                .await
                .err()
                .unwrap();
            assert_eq!(
                err.kind(),
                ErrorKind::PoolFull(if origins == 1 {
                    PoolLimit::Origins
                } else if same_host {
                    PoolLimit::ConnectionsPerHost
                } else {
                    PoolLimit::Connections
                })
            );
            drop(reservation);
            let Checkout::Reused(reused) = pool
                .checkout(&a, Protocol::Http1, path(), &home, 0, &end)
                .await
                .unwrap()
            else {
                panic!()
            };
            drop(reused);
            assert!(matches!(
                pool.checkout(other, Protocol::Http1, Shared, &home, 0, &end)
                    .await,
                Ok(Checkout::Dial(..))
            ));
        }
    }
}
