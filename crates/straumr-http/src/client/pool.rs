//! Connection admission and reuse. The pool never runs a connector or a pump.
use super::*;
use async_lock::{Mutex as Gate, MutexGuardArc, Semaphore, SemaphoreGuardArc};
use std::sync::{Mutex, MutexGuard};

type Origins = HashMap<Arc<url::Origin>, Origin>;

pub(super) struct Pool {
    origins: Mutex<Origins>,
    admission: Arc<Semaphore>,
    max_origins: usize,
    max_connections_per_host: usize,
    max_idle: usize,
    prefer_h2: bool,
}

#[derive(PartialEq, Eq)]
pub(super) enum RoutePartition {
    Shared,
    Path(String),
}

struct Connection {
    partition: RoutePartition,
    entry: Entry,
}

struct DialFailure {
    at: Instant,
    partition: RoutePartition,
    error: Error,
}

struct Origin {
    last_checkout: Instant,
    connections: Vec<Connection>,
    negotiated_h1: bool,
    gate: Arc<Gate<()>>,
    // One clone per outstanding dial. Clones are minted only under the
    // topology lock. Dropping a cancelled dial needs no lock or cleanup task.
    pending: Arc<()>,
    failure: Option<DialFailure>,
}

impl Origin {
    fn new(started: Instant) -> Self {
        Self {
            last_checkout: started,
            connections: Vec::new(),
            negotiated_h1: false,
            gate: Arc::default(),
            pending: Arc::default(),
            failure: None,
        }
    }

    fn dialing(&self) -> usize {
        Arc::strong_count(&self.pending) - 1
    }

    fn evictable(&self) -> bool {
        self.dialing() == 0
            && Arc::strong_count(&self.gate) == 1
            && self
                .connections
                .iter()
                .all(|c| c.entry.closed() || c.entry.idle())
    }

    fn evict_idle(&mut self) -> Option<Connection> {
        let index = self.connections.iter().position(|c| c.entry.idle())?;
        Some(self.connections.swap_remove(index))
    }

    // Reservations and idle eviction both run under the topology lock.
    // Pumps can concurrently return permits, but cannot take new ones.
    fn prune(&mut self, max_idle: usize) -> bool {
        let mut idle = 0;
        self.connections.retain(|c| {
            if c.entry.closed() {
                return false;
            }
            if c.entry.idle() {
                idle += 1;
                return idle <= max_idle;
            }
            true
        });
        idle > max_idle
    }
}

struct Admission {
    gate: Arc<Gate<()>>,
    serialize: bool,
    retired: bool,
}

pub(super) enum Checkout<'a> {
    Reused(Reservation),
    Dial(DialTicket<'a>, SemaphoreGuardArc),
}

// The gate stays locked through checkin so concurrent HTTP/2 callers can
// share the first connection or observe its failure before deciding to dial.
pub(super) struct DialTicket<'a> {
    pool: &'a Pool,
    key: &'a Arc<url::Origin>,
    partition: RoutePartition,
    pending: Arc<()>,
    _gate: Option<MutexGuardArc<()>>,
}

impl DialTicket<'_> {
    pub fn checkin(self, entry: Entry, protocol: Protocol) -> Result<()> {
        let mut origins = self.pool.lock()?;
        let origin = origins
            .get_mut(self.key)
            .ok_or(Error::new(ErrorKind::NotSent))?;
        origin.negotiated_h1 = protocol == Protocol::Http1;
        origin.connections.push(Connection {
            partition: self.partition,
            entry,
        });
        // Replace the dial with its connection atomically for the host cap.
        drop(self.pending);
        Ok(())
    }

    pub fn failed(self, at: Instant, error: Error) -> Result<()> {
        straumr_diagnostics::report!(straumr_diagnostics::Event::HttpDialFailed);
        let mut origins = self.pool.lock()?;
        let origin = origins
            .get_mut(self.key)
            .ok_or(Error::new(ErrorKind::NotSent))?;
        origin.failure = Some(DialFailure {
            at,
            partition: self.partition,
            error,
        });
        drop(self.pending);
        Ok(())
    }
}

impl Pool {
    pub fn new(cfg: &Config) -> Self {
        Self {
            origins: Mutex::default(),
            admission: Arc::new(Semaphore::new(cfg.limits.connections)),
            max_origins: cfg.limits.origins,
            max_connections_per_host: cfg.max_connections_per_host,
            max_idle: cfg.idle_pool.map_or(0, |p| p.max_per_host.get()),
            prefer_h2: cfg.protocol == Protocol::Http2,
        }
    }

    // A poisoned topology cannot safely admit more work.
    fn lock(&self) -> Result<MutexGuard<'_, Origins>> {
        self.origins
            .lock()
            .map_err(|_| Error::new(ErrorKind::Transport))
    }

    fn enter(&self, key: &Arc<url::Origin>, started: Instant) -> Result<Admission> {
        let mut origins = self.lock()?;
        let mut retired = false;
        let evict = origins.len() >= self.max_origins && !origins.contains_key(key);
        if evict {
            let victim = origins
                .iter()
                .filter(|(_, p)| p.evictable())
                .min_by_key(|(_, p)| p.last_checkout)
                .map(|(k, _)| Arc::clone(k))
                .ok_or(Error::new(ErrorKind::OriginLimit))?;
            retired = origins
                .remove(&victim)
                .is_some_and(|p| p.connections.iter().any(|c| !c.entry.closed()));
        }
        let origin = origins
            .entry(Arc::clone(key))
            .or_insert_with(|| Origin::new(started));
        origin.last_checkout = origin.last_checkout.max(started);
        // This clone pins the origin across the wait for its gate.
        let gate = Arc::clone(&origin.gate);
        let serialize = self.prefer_h2 && !origin.negotiated_h1;
        drop(origins);
        if evict {
            straumr_diagnostics::report!(straumr_diagnostics::Event::HttpOriginsEvicted {
                count: 1
            });
        }
        Ok(Admission {
            gate,
            serialize,
            retired,
        })
    }

    pub async fn checkout<'a>(
        &'a self,
        key: &'a Arc<url::Origin>,
        partition: RoutePartition,
        started: Instant,
        deadline: &Deadline<&dyn Clock>,
    ) -> Result<Checkout<'a>> {
        let Admission {
            gate,
            serialize,
            mut retired,
        } = self.enter(key, started)?;
        let guard = if serialize {
            Some(
                deadline
                    .race(
                        async { Ok(gate.lock_arc().await) },
                        Error::new(ErrorKind::ConnectTimeout),
                    )
                    .await?,
            )
        } else {
            None
        };
        let (pending, permit) = {
            let mut origins = self.lock()?;
            let origin = origins.get_mut(key).ok_or(Error::new(ErrorKind::NotSent))?;
            retired |= origin.prune(self.max_idle);
            if self.max_idle > 0
                && let Some(reservation) = origin
                    .connections
                    .iter()
                    .filter(|c| c.partition == partition)
                    .find_map(|c| c.entry.reserve())
            {
                return Ok(Checkout::Reused(reservation));
            }
            if let Some(failure) = &origin.failure {
                if failure.at < started {
                    origin.failure = None;
                } else if failure.partition == partition {
                    let error = failure.error.clone();
                    drop(origins);
                    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpDialFailureReused);
                    return Err(error);
                }
            }
            if origin.connections.len() + origin.dialing() >= self.max_connections_per_host {
                origin.evict_idle().ok_or(Error::new(ErrorKind::NotSent))?;
                retired = true;
            }
            let pending = Arc::clone(&origin.pending);
            let permit = self.admission.try_acquire_arc();
            if permit.is_none() && !retired {
                origins
                    .values_mut()
                    .find_map(Origin::evict_idle)
                    .ok_or(Error::new(ErrorKind::NotSent))?;
            }
            (pending, permit)
        };
        // A retired entry's pump owns the global permit until it exits.
        // Only wait if we actually made room, including during origin pruning.
        let permit = match permit {
            Some(permit) => permit,
            None => {
                deadline
                    .race(
                        async { Ok(self.admission.acquire_arc().await) },
                        Error::new(ErrorKind::ConnectTimeout),
                    )
                    .await?
            }
        };
        Ok(Checkout::Dial(
            DialTicket {
                pool: self,
                key,
                partition,
                pending,
                _gate: guard,
            },
            permit,
        ))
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

    fn deadline(cfg: &Config) -> Deadline<&dyn Clock> {
        Deadline::new(
            Instant::now() + Duration::from_secs(1),
            cfg.clock.as_ref(),
            Driver::Tokio,
        )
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
        let now = Instant::now();
        let end = deadline(&cfg);
        let dial = pool.checkout(&a, Shared, now, &end).await.unwrap();
        for k in [&a, &b] {
            assert_eq!(
                pool.checkout(k, Shared, now, &end)
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                ErrorKind::NotSent
            );
        }
        drop(dial);
        assert!(matches!(
            pool.checkout(&a, Shared, now, &end).await,
            Ok(Checkout::Dial(..))
        ));
    }

    #[tokio::test]
    async fn origin_limit_evicts_only_the_oldest_eligible_origin() {
        let mut cfg = Config::default();
        cfg.limits.origins = 2;
        let pool = Pool::new(&cfg);
        let (a, b, c) = (key("a.test"), key("b.test"), key("c.test"));
        let now = Instant::now();
        let end = deadline(&cfg);
        let first = pool.checkout(&a, Shared, now, &end).await.unwrap();
        let second = pool.checkout(&b, Shared, now, &end).await.unwrap();
        assert_eq!(
            pool.checkout(&c, Shared, now, &end)
                .await
                .err()
                .unwrap()
                .kind(),
            ErrorKind::OriginLimit
        );
        drop((first, second));
        drop(
            pool.checkout(&a, Shared, now + Duration::from_millis(1), &end)
                .await
                .unwrap(),
        );
        drop(
            pool.checkout(&c, Shared, now + Duration::from_millis(2), &end)
                .await
                .unwrap(),
        );
        let origins = pool.lock().unwrap();
        assert!(origins.contains_key(&a) && origins.contains_key(&c));
        assert!(!origins.contains_key(&b));
    }

    #[tokio::test]
    async fn h2_waiters_share_only_overlapping_failures_in_their_partition() {
        let cfg = Config {
            protocol: Protocol::Http2,
            ..Config::default()
        };
        let pool = Pool::new(&cfg);
        let a = key("a.test");
        let now = Instant::now();
        let end = deadline(&cfg);
        let path = || Path("/a".into());
        let Checkout::Dial(ticket, permit) = pool.checkout(&a, path(), now, &end).await.unwrap()
        else {
            panic!()
        };
        let mut waiter = std::pin::pin!(pool.checkout(&a, path(), now, &end));
        assert!(poll_once(&mut waiter).await.is_none());
        let expired = Deadline::new(now, cfg.clock.as_ref(), Driver::Tokio);
        assert_eq!(
            pool.checkout(&a, path(), now, &expired)
                .await
                .err()
                .unwrap()
                .kind(),
            ErrorKind::ConnectTimeout
        );
        drop(permit);
        ticket.failed(now, Error::new(ErrorKind::Connect)).unwrap();
        assert_eq!(waiter.await.err().unwrap().kind(), ErrorKind::Connect);
        assert!(matches!(
            pool.checkout(&a, Path("/b".into()), now, &end).await,
            Ok(Checkout::Dial(..))
        ));
        assert!(matches!(
            pool.checkout(&a, path(), now + Duration::from_nanos(1), &end)
                .await,
            Ok(Checkout::Dial(..))
        ));
    }

    #[tokio::test]
    async fn h2_waiter_uses_checked_in_capacity_only_when_reuse_is_enabled() {
        for idle_pool in [None, Config::default().idle_pool] {
            let cfg = Config {
                protocol: Protocol::Http2,
                max_connections_per_host: 1,
                idle_pool,
                ..Config::default()
            };
            let pool = Pool::new(&cfg);
            let a = key("a.test");
            let now = Instant::now();
            let end = deadline(&cfg);
            let Checkout::Dial(ticket, permit) =
                pool.checkout(&a, Shared, now, &end).await.unwrap()
            else {
                panic!()
            };
            let mut waiter = std::pin::pin!(pool.checkout(&a, Shared, now, &end));
            assert!(poll_once(&mut waiter).await.is_none());
            let transport =
                Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
            let (entry, reservation) =
                session::spawn(transport, Arc::new(cfg.clone()), Driver::Tokio, permit).unwrap();
            ticket.checkin(entry, Protocol::Http2).unwrap();
            if idle_pool.is_some() {
                assert!(matches!(waiter.await, Ok(Checkout::Reused(_))));
            } else {
                assert_eq!(waiter.await.err().unwrap().kind(), ErrorKind::NotSent);
            }
            drop(reservation);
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
            let now = Instant::now();
            let end = deadline(&cfg);
            let path = || Path("/a".into());
            let Checkout::Dial(ticket, permit) =
                pool.checkout(&a, path(), now, &end).await.unwrap()
            else {
                panic!()
            };
            let transport =
                Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
            let (entry, reservation) =
                session::spawn(transport, Arc::new(cfg.clone()), Driver::Tokio, permit).unwrap();
            ticket.checkin(entry, Protocol::Http1).unwrap();
            let other = if same_host { &a } else { &b };
            let err = pool.checkout(other, Shared, now, &end).await.err().unwrap();
            assert_eq!(
                err.kind(),
                if origins == 1 {
                    ErrorKind::OriginLimit
                } else {
                    ErrorKind::NotSent
                }
            );
            drop(reservation);
            let Checkout::Reused(reused) = pool.checkout(&a, path(), now, &end).await.unwrap()
            else {
                panic!()
            };
            drop(reused);
            assert!(matches!(
                pool.checkout(other, Shared, now, &end).await,
                Ok(Checkout::Dial(..))
            ));
        }
    }
}
