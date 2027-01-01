//! System and custom lookups, admission and resolver errors.
use super::*;
use crate::offload::Places;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
};

/// An OS lookup concurrency budget. Clones share permits even across clients.
/// By default all clients and standalone socket lookups share [Self::DEFAULT_CAPACITY]
/// permits. [Self::new] creates an independent pool with its own queue. When all permits
/// and [Self::WAITER_LIMIT] waiting places are taken, another lookup fails locally with
/// [io::ErrorKind::QuotaExceeded].
///
/// Each lookup runs on a thread of its own, with either
/// driver, and counts until the system has answered, also if nobody waits for it any more.
#[derive(Clone)]
pub struct DnsPool(pub(super) Arc<Places>);
impl std::fmt::Debug for DnsPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DnsPool(..)")
    }
}

impl DnsPool {
    /// Total permits, including those in use.
    pub fn capacity(&self) -> usize {
        self.0.1
    }

    /// Whether both pools draw on the same permits.
    pub fn shares_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn new(concurrency: NonZeroUsize) -> Self {
        Self(Places::new(concurrency.get()))
    }
}

impl Default for DnsPool {
    fn default() -> Self {
        static SHARED: LazyLock<DnsPool> =
            LazyLock::new(|| DnsPool(Places::new(DnsPool::DEFAULT_CAPACITY)));
        SHARED.clone()
    }
}

impl DnsPool {
    /// Asks the system, and returns what it says, also if that is nothing.
    pub(super) async fn lookup(
        &self,
        connection: ClientConnection,
        host: &str,
        port: u16,
        observer: &DialWaitObserver,
    ) -> Result<Vec<SocketAddr>, LookupError> {
        // The OS resolver is synchronous. The place goes with the
        // work, so cancelling its waiter cannot admit another lookup
        // until the OS call has actually returned.
        // The network is waited on only once a thread makes that
        // call: until then the wait is on this side.
        observer.on(DialWait::Local);
        let place = self
            .0
            .take_reporting(|| {
                straumr_diagnostics::report!(crate::telemetry::Event::DialLookupQueued {
                    connection
                });
            })
            .await
            .map_err(local_lookup(
                straumr_host::failure::SocketOperation::LookupAdmission,
            ))?;
        let host = host.to_owned();
        Self::ask(place, observer.clone(), move || {
            straumr_host::dns::lookup(&host, port)
        })
        .await
    }

    async fn ask(
        place: crate::offload::Place,
        observer: DialWaitObserver,
        lookup: impl FnOnce() -> Result<Vec<SocketAddr>, LookupError> + Send + 'static,
    ) -> Result<Vec<SocketAddr>, LookupError> {
        use std::sync::Arc;
        let waiting = Arc::new(());
        let waiter = Arc::downgrade(&waiting);
        let ask = move || {
            if waiter.strong_count() == 0 {
                return Err(LookupError::Local(io::ErrorKind::Interrupted.into()));
            }
            observer.on(DialWait::Resolver);
            // The callback may have blocked through cancellation. Upgrading
            // commits to the OS call, which keeps its place until it returns.
            let _started = waiter
                .upgrade()
                .ok_or_else(|| LookupError::Local(io::ErrorKind::Interrupted.into()))?;
            lookup()
        };
        let result = crate::offload::run(place, ask, |_| ()).await;
        drop(waiting);
        result.map_err(local_lookup(
            straumr_host::failure::SocketOperation::LookupWorker,
        ))?
    }
}
fn local_lookup(
    operation: straumr_host::failure::SocketOperation,
) -> impl FnOnce(io::Error) -> LookupError {
    move |cause| LookupError::Local(operation.failed(cause).into())
}

fn excess() -> ResolutionError {
    ResolutionError::Invalid(InvalidAddress::TooMany)
}

/// A nonempty list of dial endpoints, each with a nonzero port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addresses(Vec<SocketAddr>);
impl std::ops::Deref for Addresses {
    type Target = [SocketAddr];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl TryFrom<Vec<SocketAddr>> for Addresses {
    type Error = ResolutionError;
    fn try_from(mut list: Vec<SocketAddr>) -> Result<Self, ResolutionError> {
        if list.len() > ANSWERS {
            return Err(excess());
        }
        if list.iter().any(|addr| addr.port() == 0) {
            return Err(ResolutionError::Invalid(InvalidAddress::ZeroPort));
        }
        let mut unique = std::collections::BTreeSet::new();
        list.retain(|addr| unique.insert(*addr));
        if list.is_empty() {
            Err(LookupError::Missing(io::ErrorKind::NotFound.into()).into())
        } else {
            Ok(Self(list))
        }
    }
}
impl Addresses {
    pub fn into_vec(self) -> Vec<SocketAddr> {
        self.0
    }
}

/// What [`Resolver::resolve`] returns.
pub type Resolve = Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, LookupError>> + Send>>;

/// A name lookup in place of the system's. It is asked for the name of whatever is
/// dialled from here: the origin of a direct connection, a proxy, and the origin behind a
/// SOCKS proxy that takes addresses only. It is not asked about a [known host](known_host).
///
/// Each returned address selects a complete local TCP endpoint, including its
/// nonzero port. This does not change the HTTP authority or TLS name. For a
/// SOCKS destination only the address is used and the requested port is kept.
///
/// An empty list means that the name did not resolve.
/// Which error it is decides whether a proxy connector goes on to its next route, and
/// whether a proxy whose name was asked for counts as down. [`Local`](LookupError::Local) does
/// neither. It is for a failure on this side, such as a queue that is full, and for a name
/// that nobody may connect to. `Unknown` means the resolver could not
/// answer, including when its own timeout elapsed. Only `Missing` or an empty list
/// asserts that the name has no address.
///
/// Both constructing and polling the returned future run on the caller's
/// executor. Neither may block. Offload synchronous name service calls.
pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> Resolve;
}

/// The addresses of a host that no lookup is needed for: an address without brackets,
/// `localhost` and every name below it.
///
/// Those names are loopback without asking DNS (RFC 6761 section 6.3), so a resolver or a
/// network cannot point them elsewhere. Version 4 first: a local server bound only to
/// 127.0.0.1 is the common case.
pub fn known_addresses(host: &str) -> Option<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![ip]);
    }
    straumr_http_core::grammar::Host::Name(host)
        .loopback()
        .map(|_| vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()])
}

/// The [known addresses](known_addresses) with a port for dialing.
pub fn known_host(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    Some(
        known_addresses(host)?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect(),
    )
}

fn lookup_wait(end: Cutoff, outer: DialWaitObserver) -> (DialWaitObserver, impl Fn() -> bool) {
    use std::sync::atomic::{AtomicBool, Ordering};
    // Until the resolver has begun in time the wait belongs to this host.
    let local = Arc::new(AtomicBool::new(true));
    let state = Arc::clone(&local);
    let observer = DialWaitObserver::new(move |wait| {
        outer.on(wait);
        if !end.expired() {
            state.store(matches!(wait, DialWait::Local), Ordering::Release);
        }
    });
    (observer, move || local.load(Ordering::Acquire))
}

impl DialContext {
    /// Resolve a host within the given time. A system call already in
    /// progress keeps its DNS permit until the worker returns.
    pub async fn resolve_until(
        &self,
        host: &str,
        port: u16,
        cutoff: &Cutoff,
        observer: &DialWaitObserver,
    ) -> Result<Addresses, ResolutionError> {
        let (watch, local) = lookup_wait(cutoff.clone(), observer.clone());
        match cutoff
            .race(
                self.resolve(host, port, &watch),
                ResolutionError::ResolverExpired,
            )
            .await
        {
            Err(ResolutionError::ResolverExpired) if local() => Err(ResolutionError::QueueExpired),
            result => result,
        }
    }

    /// Untimed lookup for callers that manage their own cancellation.
    /// The addresses of a host, at least one. `observer` hears nothing for a
    /// [known host](known_host).
    pub async fn resolve(
        &self,
        host: &str,
        port: u16,
        observer: &DialWaitObserver,
    ) -> Result<Addresses, ResolutionError> {
        if port == 0 {
            return Err(ResolutionError::Invalid(InvalidAddress::ZeroPort));
        }
        if let Some(list) = known_host(host, port) {
            return Addresses::try_from(list);
        }
        let list = if let Some(resolver) = &self.options().resolver {
            // Before the call, which can already do some of the work.
            observer.on(DialWait::Resolver);
            resolver.resolve(host, port).await
        } else {
            let dns = &self.options().dns;
            dns.lookup(self.connection(), host, port, observer).await
        }?;
        Addresses::try_from(list)
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn worker_start_after_expiration_cannot_erase_local_wait() {
        use crate::Cutoff;
        for late in [false, true] {
            let clock = straumr_test_support::HandClock::new();
            let limit = std::time::Duration::from_secs(1);
            let (observer, local) =
                super::lookup_wait(Cutoff::after(clock.handle(), limit), Default::default());
            observer.on(DialWait::Local);
            if late {
                clock.advance(limit);
            }
            observer.on(DialWait::Resolver);
            assert_eq!(local(), late);
        }
    }

    use super::*;
    #[test]
    fn resolver_endpoints_require_ports() {
        struct Zero;
        impl Resolver for Zero {
            fn resolve(&self, _: &str, _: u16) -> Resolve {
                Box::pin(async { Ok(vec![([127, 0, 0, 1], 0).into()]) })
            }
        }
        let context = DialContext::new(DialOptions {
            resolver: Some(straumr_base::Shared::new(Arc::new(Zero))),
            ..Default::default()
        });
        for (host, port) in [("zero.test", 80), ("localhost", 0)] {
            let error = futures_lite::future::block_on(context.resolve(
                host,
                port,
                &DialWaitObserver::default(),
            ))
            .unwrap_err();
            assert!(matches!(
                error,
                ResolutionError::Invalid(InvalidAddress::ZeroPort)
            ));
        }
    }

    #[test]
    fn empty_resolution_has_the_same_failure_as_an_empty_dial() {
        struct Empty;
        impl Resolver for Empty {
            fn resolve(&self, _: &str, _: u16) -> Resolve {
                Box::pin(async { Ok(Vec::new()) })
            }
        }
        let context = DialContext::new(DialOptions {
            resolver: Some(straumr_base::Shared::new(Arc::new(Empty))),
            ..Default::default()
        });
        let error = futures_lite::future::block_on(context.resolve(
            "empty.test",
            80,
            &DialWaitObserver::default(),
        ))
        .unwrap_err();
        assert!(
            matches!(error, ResolutionError::Lookup(LookupError::Missing(e)) if e.kind()==io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn localhost_names_never_reach_dns() {
        struct Elsewhere;
        impl Resolver for Elsewhere {
            fn resolve(&self, host: &str, _: u16) -> Resolve {
                panic!("asked about {host}")
            }
        }
        let options = DialOptions {
            resolver: Some(straumr_base::Shared::new(Arc::new(Elsewhere))),
            ..DialOptions::default()
        };
        let loopback: Vec<SocketAddr> =
            vec!["127.0.0.1:8".parse().unwrap(), "[::1]:8".parse().unwrap()];
        for name in ["localhost", "LocalHost.", "app.localhost", "a.b.localhost."] {
            let got = futures_lite::future::block_on(DialContext::new(options.clone()).resolve(
                name,
                8,
                &DialWaitObserver::default(),
            ))
            .unwrap();
            assert_eq!(&*got, &loopback, "{name}");
        }
        for name in ["localhost.example", "notlocalhost", "localhostx"] {
            assert!(
                straumr_http_core::grammar::Host::Name(name)
                    .loopback()
                    .is_none(),
                "{name}"
            );
        }
    }

    #[test]
    #[cfg(feature = "blocking")]
    fn queued_lookup_timeout_has_a_local_cause() {
        use crate::{
            ClientPurpose, Connect, Connector, ConnectorStage, Driver, ErrorKind, HttpProtocol,
            OriginHost, RouteRequirement, Target, Tcp, Url,
        };
        use straumr_test_support::{HandClock, Wait};

        const LIMIT: std::time::Duration = std::time::Duration::from_millis(100);
        struct Queued(Arc<HandClock>);
        impl Connector for Queued {
            fn connect(&self, target: Target) -> Connect<'_> {
                Box::pin(async move {
                    let mut dial = Tcp.connect(target);
                    // With the only permit held, plain TCP first yields in the DNS queue.
                    assert!(futures_lite::future::poll_once(&mut dial).await.is_none());
                    assert!(self.0.waiting(Wait::One(LIMIT)));
                    self.0.advance(LIMIT);
                    dial.await
                })
            }
        }

        let clock = HandClock::new();
        let pool = DnsPool::new(NonZeroUsize::MIN);
        let _guard = pool.0.try_take().unwrap();
        let options = DialOptions {
            dns: pool,
            ..DialOptions::default()
        };
        let target = Target {
            origin: OriginHost::from_url(Url::parse("http://example.invalid/").unwrap()).unwrap(),
            address: None,
            preferred_protocol: HttpProtocol::Http1,
            context: DialContext::of(ClientConnection::next(ClientPurpose::Application), options),
            driver: Driver::Blocking,
            deadline: Cutoff::after(clock.handle(), LIMIT),
            requirement: RouteRequirement::Any,
        };
        let connector = Queued(clock);
        let error = futures_lite::future::block_on(target.connect(&connector))
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
        assert_eq!(error.stage(), ConnectorStage::Resolve);
        let cause = std::error::Error::source(&error).unwrap();
        assert!(matches!(
            cause.downcast_ref::<DialError>(),
            Some(DialError::Expired(DialWait::Local))
        ));
        assert!(format!("{error:?}").contains("Expired(Local)"));
    }

    #[cfg(unix)]
    #[test]
    fn a_resolver_shortage_preserves_both_codes() {
        let code = rustix::io::Errno::MFILE.raw_os_error();
        let failure = ResolverFailure {
            code: -1,
            system: Some(io::Error::from_raw_os_error(code).into()),
        };
        let dial = DialError::from(LookupError::Local(io::Error::other(failure).into()));
        assert_eq!(dial.raw_os_error(), Some(code));
        let DialError::Local(local) = dial else {
            panic!("expected local failure")
        };
        let pair = local.into_io().downcast::<ResolverFailure>().unwrap();
        assert_eq!(pair.code, -1);
        assert_eq!(pair.system.unwrap().raw_os_error(), Some(code));
    }

    #[test]
    fn lookup_cancelled_during_notification_skips_the_system_call() {
        use futures_lite::future::{block_on, poll_once};
        use std::sync::{
            Barrier,
            atomic::{AtomicBool, Ordering},
        };
        let pool = DnsPool::new(std::num::NonZeroUsize::MIN);
        let gate = Arc::new(Barrier::new(2));
        let worker = Arc::clone(&gate);
        let observer = DialWaitObserver::new(move |_| {
            worker.wait();
            worker.wait();
        });
        let called = Arc::new(AtomicBool::new(false));
        let record = Arc::clone(&called);
        let mut request = Box::pin(DnsPool::ask(
            pool.0.try_take().unwrap(),
            observer,
            move || {
                record.store(true, Ordering::Relaxed);
                Ok(Vec::new())
            },
        ));
        assert!(block_on(poll_once(&mut request)).is_none());
        gate.wait();
        drop(request);
        assert!(pool.0.try_take().is_none());
        gate.wait();
        let _place = block_on(pool.0.take()).unwrap();
        assert!(!called.load(Ordering::Relaxed));
    }

    #[test]
    fn a_full_dns_queue_refuses_locally_until_a_waiter_leaves() {
        use futures_lite::future::{block_on, poll_once};
        let shared = DialOptions::default().dns;
        assert!(shared.shares_with(&DnsPool::default()));
        assert_eq!(shared.capacity(), DnsPool::DEFAULT_CAPACITY);
        let pool = DnsPool::new(NonZeroUsize::MIN);
        assert!(!pool.shares_with(&shared));
        // Hold the sole permit throughout. Even a newly admitted waiter cannot start DNS.
        let _held = pool.0.try_take().unwrap();
        let dial = DialContext::new(DialOptions {
            dns: pool,
            ..Default::default()
        });
        let observer = DialWaitObserver::default();
        let lookup = || Box::pin(dial.resolve("example.invalid", 80, &observer));
        let mut waiting = Vec::new();
        for _ in 0..DnsPool::WAITER_LIMIT {
            let mut request = lookup();
            assert!(block_on(poll_once(&mut request)).is_none());
            waiting.push(request);
        }
        let Some(Err(ResolutionError::Lookup(LookupError::Local(cause)))) =
            block_on(poll_once(lookup()))
        else {
            panic!("expected a local refusal");
        };
        assert_eq!(cause.kind(), io::ErrorKind::QuotaExceeded);
        drop(waiting.pop().unwrap());
        assert!(block_on(poll_once(lookup())).is_none());
    }

    #[test]
    fn lookup_budget_is_shared_and_bypassed_for_loopback() {
        use futures_lite::future::{block_on, poll_once};
        let pool = DnsPool::new(std::num::NonZeroUsize::MIN);
        let clone = pool.clone();
        let options = DialOptions {
            dns: clone,
            ..DialOptions::default()
        };
        let _guard = pool.0.try_take().unwrap();
        // Waiting for a place in the queue is a wait on this side.
        let heard = std::sync::Arc::new(std::sync::Mutex::new(None));
        let log = std::sync::Arc::clone(&heard);
        let observer = DialWaitObserver::new(move |w| *log.lock().unwrap() = Some(w));
        assert!(
            block_on(poll_once(DialContext::new(options.clone()).resolve(
                "example.invalid",
                80,
                &observer
            )))
            .is_none()
        );
        assert_eq!(*heard.lock().unwrap(), Some(DialWait::Local));
        let local = block_on(DialContext::new(options.clone()).resolve("localhost", 80, &observer))
            .unwrap();
        assert_eq!(local.len(), 2);
    }
}
