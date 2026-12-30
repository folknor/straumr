//! System and custom lookups, admission and resolver errors.
use super::*;
use crate::offload::Places;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
};
use tuning::DEFAULT_LOOKUPS;
/// An OS lookup concurrency budget. Clones share permits even across clients.
/// By default all clients and standalone socket lookups share 16 permits.
///
/// It is the only limit there is. Each lookup runs on a thread of its own, with either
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
        static SHARED: LazyLock<DnsPool> = LazyLock::new(|| DnsPool(Places::new(DEFAULT_LOOKUPS)));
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
                straumr_diagnostics::report!(straumr_diagnostics::Event::HttpLookupQueued {
                    connection
                });
            })
            .await
            .map_err(LookupError::local(
                straumr_diagnostics::SocketOperation::LookupAdmission,
            ))?;
        let host = host.to_owned();
        Self::ask(place, observer.clone(), move || ask_system(&host, port)).await
    }

    async fn ask(
        place: crate::offload::Place,
        observer: DialWaitObserver,
        lookup: impl FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
    ) -> Result<Vec<SocketAddr>, LookupError> {
        use std::sync::Arc;
        let waiting = Arc::new(());
        let waiter = Arc::downgrade(&waiting);
        let ask = move || {
            if waiter.strong_count() == 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            observer.on(DialWait::Resolver);
            // The callback may have blocked through cancellation. Upgrading
            // commits to the OS call, which keeps its place until it returns.
            let _started = waiter.upgrade().ok_or(io::ErrorKind::Interrupted)?;
            lookup()
        };
        let result = crate::offload::run(place, ask, |_| ()).await;
        drop(waiting);
        result
            .map_err(LookupError::local(
                straumr_diagnostics::SocketOperation::LookupWorker,
            ))?
            .map_err(LookupError::from)
    }
}
/// What the system says of a name, or what it was short of.
///
/// On Unix the standard library drops the code of a lookup that failed. The code would
/// not do either: glibc says of a process that may open nothing more that the name does not
/// exist, since it could not read its settings or ask anybody. What was refused is still in
/// `errno` then, as it is after a failed allocation. POSIX gives that a meaning only for
/// `EAI_SYSTEM`, so this is evidence and no promise. It is enough: a shortage that is taken
/// for a missing name marks a proxy as down and sends the request another way, while a missing
/// name that is taken for a shortage costs one request that no other route is tried.
fn ask_system(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    // Whoever ran on this thread before can have left anything there.
    #[cfg(unix)]
    errno::set_errno(errno::Errno(0));
    let found = (host, port).to_socket_addrs();
    #[cfg(unix)]
    let found = found.map_err(|said| short_of(said, io::Error::last_os_error()));
    found.map(|answers| answers.take(ANSWERS + 1).collect())
}

/// Evidence of local resource exhaustion alongside a resolver failure.
/// The OS code is a hint left by the resolver, not a guaranteed diagnosis.
#[cfg(unix)]
pub struct ResolverShortage {
    pub resolver: io::Error,
    pub shortage: io::Error,
}
#[cfg(unix)]
impl std::fmt::Debug for ResolverShortage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolverShortage")
            .field("resolver", &self.resolver.kind())
            .field("code", &self.shortage.raw_os_error())
            .finish()
    }
}
#[cfg(unix)]
impl std::fmt::Display for ResolverShortage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("resolver failed with evidence of a local resource shortage")
    }
}
#[cfg(unix)]
impl std::error::Error for ResolverShortage
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.resolver)
    }
}

/// The shortage, unless the error is one of the system already.
#[cfg(unix)]
fn short_of(said: io::Error, left: io::Error) -> io::Error {
    if said.raw_os_error().is_none() && straumr_time::tcp::exhausted(&left) {
        io::Error::new(
            left.kind(),
            ResolverShortage {
                resolver: said,
                shortage: left,
            },
        )
    } else {
        said
    }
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
            Err(LookupError::Unreachable(io::ErrorKind::NotFound.into()).into())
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
/// that nobody may connect to. `Silent` is for a question that got no answer.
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
            resolver: Some(Arc::new(Zero)),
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
            resolver: Some(Arc::new(Empty)),
            ..Default::default()
        });
        let error = futures_lite::future::block_on(context.resolve(
            "empty.test",
            80,
            &DialWaitObserver::default(),
        ))
        .unwrap_err();
        assert!(
            matches!(error, ResolutionError::Lookup(LookupError::Unreachable(e)) if e.kind()==io::ErrorKind::NotFound)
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
            resolver: Some(Arc::new(Elsewhere)),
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
    #[cfg(feature = "high-level-client")]
    #[cfg(feature = "blocking")]
    fn queued_lookup_timeout_has_a_local_cause() {
        use crate::{
            BlockingClient, Config, Connect, ConnectStage, Connector, ErrorKind, Request, Target,
            Tcp,
        };
        use straumr_test_support::{HandClock, patience, watched};

        const LIMIT: std::time::Duration = std::time::Duration::from_millis(100);
        struct Queued(Arc<HandClock>);
        impl Connector for Queued {
            fn connect(&self, target: Target) -> Connect<'_> {
                Box::pin(async move {
                    let mut dial = Tcp.connect(target);
                    // With the only permit held, plain TCP first yields in the DNS queue.
                    assert!(futures_lite::future::poll_once(&mut dial).await.is_none());
                    assert!(self.0.waits(LIMIT));
                    self.0.advance(LIMIT);
                    dial.await
                })
            }
        }

        let clock = HandClock::new();
        let pool = DnsPool::new(std::num::NonZeroUsize::MIN);
        let _guard = pool.0.try_take().unwrap();
        let mut config = Config::default();
        config.dial.dns = pool;
        config.clock = Some(clock.handle());
        config.connector = Arc::new(Queued(clock));
        config.connect_timeout =
            straumr_time::Timeout::After(crate::NonZeroDuration::new(LIMIT).unwrap());
        let client = BlockingClient::try_new(config).unwrap();
        let request = Request::get("http://example.invalid/").unwrap();
        let error = watched(patience(), move || client.send(request).err().unwrap());
        assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
        assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
        let cause = std::error::Error::source(&error).unwrap();
        assert!(matches!(
            cause.downcast_ref::<DialError>(),
            Some(DialError::Expired(DialWait::Local))
        ));
        assert!(format!("{error:?}").contains("Expired(Local)"));
    }

    #[cfg(unix)]
    #[test]
    fn only_a_shortage_takes_the_place_of_what_the_resolver_said() {
        use rustix::io::Errno;
        let os = |code: Errno| io::Error::from_raw_os_error(code.raw_os_error());
        let said = || io::Error::other("no such name");
        for code in [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM] {
            let error = short_of(said(), os(code));
            let dial = DialError::from(LookupError::from(error));
            assert_eq!(dial.raw_os_error(), Some(code.raw_os_error()));
            let DialError::Local(local) = dial else {
                panic!("expected local failure")
            };
            let pair = local.downcast::<ResolverShortage>().unwrap();
            assert_eq!(pair.resolver.to_string(), "no such name");
            assert_eq!(pair.shortage.raw_os_error(), Some(code.raw_os_error()));
            // The error of the system itself is better evidence.
            let error = short_of(os(Errno::TIMEDOUT), os(code));
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        // A lookup leaves these behind too, whatever comes of it.
        for code in [Errno::NETUNREACH, Errno::NOENT, Errno::AGAIN] {
            assert!(short_of(said(), os(code)).raw_os_error().is_none());
        }
        // Left by somebody else, and the resolver is not even asked for such a name.
        errno::set_errno(errno::Errno(Errno::MFILE.raw_os_error()));
        let error = ask_system("a\0b", 80).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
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
