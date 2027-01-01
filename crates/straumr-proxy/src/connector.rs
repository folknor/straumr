//! Takes a target through its routes to an open stream.
use crate::{
    ConnectError, ConnectFailure, DialStep, DialTarget, Handshake, HandshakeError as H, Limits,
    LoginProvider, Network, Proxy, Resolver, Route, RouteError as Error, RouteStep, SystemNetwork,
    Target, TimeLimit, TlsPolicy,
    auth::{Decision, Gate},
    down::{DownList, Reader},
    drive::Progress,
    error::RouteResult as Result,
    forward::{Forward, Mode},
    logins::{Key, Logins, Permit},
    network_change::{NetworkChanges, PerNetwork},
    socket::Driver,
    unclaimed::Unclaimed,
    work::grant::Helped,
};
use crate::{Socks5Reply, SocksReply};
use futures_lite::future;
#[cfg(test)]
use std::time::Duration;
use std::{
    fmt,
    net::SocketAddr,
    sync::{Arc, OnceLock, Weak},
};
use straumr_base::time::{Clock, Cutoff};
use straumr_dial::{DialContext, DialOptions};

pub(crate) mod network;
use network::Means;
mod attempt;
mod destinations;
mod dial;
mod job;
mod leg;
mod proxy_tls;
mod report;
mod search;
mod tunnel;
mod verdict;
use attempt::{Attempt, AttemptProgress};
pub(crate) use attempt::{Plan, WaitSink};
use leg::negotiate;
use proxy_tls::Heard;
use report::SelectionFailure;
use search::Search;
use tunnel::Inner;
pub use tunnel::{BlockingTunnel, Tunnel};
use verdict::Reach;

/// A provider can change its answer. Ordering and dialing see only
/// its first answer for this candidate, even across SOCKS retries.
#[derive(Clone)]
pub(crate) struct Choice {
    mode: Mode,
    decision: Arc<OnceLock<Decision>>,
}
impl Choice {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            decision: Arc::default(),
        }
    }
    fn select(&self, connector: &ProxyConnector, proxy: &Proxy) -> &Decision {
        self.decision
            .get_or_init(|| Decision::select(self.mode, proxy, connector.provider.clone()))
    }
    fn tunnels(&self, connector: &ProxyConnector, proxy: &Proxy) -> bool {
        // Ordering alone need not consult a provider on a mandatory tunnel.
        !self.mode.allows_forwarding(proxy)
            || matches!(self.select(connector, proxy), Decision::Tunnel(_))
    }
}

/// Resolver identity stays with the same login decision through reordering.
#[derive(Clone)]
pub(crate) struct Candidate<'a> {
    pub route: &'a Route,
    position: crate::model::RoutePosition,
    choice: Choice,
    pub compares_tunnels: bool,
}
impl<'a> Candidate<'a> {
    pub fn list(
        routes: &'a [Route],
        mode: Mode,
        through: impl Fn(usize, &Proxy, &Choice) -> bool,
    ) -> Vec<Self> {
        routes
            .iter()
            .enumerate()
            .map(|(i, route)| {
                let choice = Choice::new(mode);
                let compares_tunnels = match route {
                    Route::Direct => false,
                    Route::Proxy(p) => through(i, p, &choice),
                };
                let position =
                    crate::model::RoutePosition::new(i, routes.len()).expect("enumerated route");
                Self {
                    route,
                    choice,
                    compares_tunnels,
                    position,
                }
            })
            .collect()
    }
    fn place(&self, connection: straumr_base::ids::ClientConnection) -> crate::model::ProxyRoute {
        crate::model::ProxyRoute {
            connection,
            position: self.position,
            proxy: match self.route {
                Route::Direct => None,
                Route::Proxy(proxy) => Some(proxy.scheme().into()),
            },
        }
    }
    pub fn index(&self) -> usize {
        self.position.index()
    }
}

type Observer = dyn Fn(&Target, &ConnectError) + Send + Sync;
type Connected<T> = std::result::Result<T, ConnectError>;
/// Both lists keep the one clock they were made with. An attempt can be on
/// any other, which nobody else could compare with.
struct Shared {
    clock: Arc<dyn Clock>,
    logins: Logins,
    down: PerNetwork<DownList>,
}
impl Shared {
    fn new(clock: Arc<dyn Clock>, network: NetworkChanges) -> Arc<Self> {
        Arc::new(Self {
            logins: Logins::new(Arc::clone(&clock)),
            down: PerNetwork::new(network),
            clock,
        })
    }
    /// What is known of proxies on this network. Whoever tries some has the same list from
    /// before the first until the last is over, so nothing that was seen on one network is
    /// held against a proxy, or forgiven it, on the next.
    fn down(&self) -> DownList {
        self.down.get(|| DownList::new(Arc::clone(&self.clock)))
    }
}

/// Opens connections along the routes a `Resolver` chooses.
///
/// Make one and share it between clients and between reconnects. It remembers which
/// logins were refused until [`Self::clear_refusal`] or [`Self::clear_refusals`],
/// and which proxies are down, until [`Resolver::network_changed`].
/// Clones have that memory in common. With one made anew for each attempt, a wrong
/// password goes out every time, which can lock the account.
///
/// [`Self::shared`] gives the whole process one that follows the system. One from
/// [`Self::new`] has a memory of its own. There is no `Default`, which would not say
/// which of the two it is.
///
/// If SOCKS 4 or 4a cannot carry the target's IPv6 address, the next configured
/// route may be tried without dialing that proxy. This includes a SOCKS 4 lookup
/// that found only IPv6 addresses. IPv4-mapped addresses count as IPv4.
///
/// Otherwise the next route is tried only when a proxy has not answered: no connection or
/// not a byte, TLS included. One that is only silent when its part of the time is over is
/// still waited for beside the next, and the first to open is used. A refusal, a broken
/// reply and a proxy that fails to authenticate itself are final. Only a proxy that was
/// passed over for that one, because it had not answered before, still gets its turn then.
#[derive(Clone)]
pub struct ProxyConnector {
    pub(crate) entropy: Arc<dyn straumr_base::entropy::EntropySource>,
    /// Of the connections opened here. An HTTP client brings its own.
    clock: Option<Arc<dyn Clock>>,
    resolver: Resolver,
    timeout: straumr_base::time::Timeout,
    keepalive: straumr_base::time::Timeout,
    limits: Limits,
    down_ttl: straumr_base::time::Timeout,
    socks_addresses: std::num::NonZeroUsize,
    login_backoff: straumr_base::time::Timeout,
    proxy_tls: TlsPolicy,
    pub(crate) origin_tls: TlsPolicy,
    provider: Option<Arc<dyn LoginProvider>>,
    observer: Option<Arc<Observer>>,
    network: Arc<dyn Network>,
    shared: Arc<Shared>,
    overrides: Overrides,
}

/// Record which opaque policies were supplied without asking application
/// code to describe itself, even through Debug.
#[derive(Clone, Default, Debug)]
struct Overrides {
    network: bool,
    entropy: bool,
    proxy_tls: bool,
    origin_tls: bool,
}
impl fmt::Debug for ProxyConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConnector")
            .field("resolver", &self.resolver)
            .field("timeout", &self.timeout)
            .field("standalone_keepalive", &self.keepalive)
            .field("limits", &self.limits)
            .field("down_ttl", &self.down_ttl)
            .field("socks_addresses", &self.socks_addresses)
            .field("login_backoff", &self.login_backoff)
            .field("login_provider", &self.provider.is_some())
            .field("observer", &self.observer.is_some())
            .field("custom_clock", &self.clock.is_some())
            .field("overrides", &self.overrides)
            .finish_non_exhaustive()
    }
}

/// A standalone tunnel has no forwarding case. The login for it is
/// selected lazily when the attempt starts, as for any mandatory tunnel.
pub(crate) trait Service: Send + Sized + 'static {
    type Opened;
    fn target(tunnel: Tunnel) -> Self::Opened;
    fn forward(self, inner: Unclaimed<Inner>, way: crate::route::Way) -> Self::Opened;
    fn select(choice: &Choice, connector: &ProxyConnector, proxy: &Proxy) -> Decision<Self>;
    fn login(&self) -> &Forward;
}
impl Service for std::convert::Infallible {
    type Opened = Tunnel;
    fn target(tunnel: Tunnel) -> Tunnel {
        tunnel
    }
    fn forward(self, _: Unclaimed<Inner>, _: crate::route::Way) -> Tunnel {
        match self {}
    }
    fn select(_: &Choice, connector: &ProxyConnector, proxy: &Proxy) -> Decision<Self> {
        Decision::Tunnel(crate::auth::RouteLogin::select(
            proxy,
            connector.provider.clone(),
        ))
    }
    fn login(&self) -> &Forward {
        match *self {}
    }
}
#[cfg(feature = "http-connector")]
impl Service for Forward {
    type Opened = Opened;
    fn target(tunnel: Tunnel) -> Opened {
        Opened::Target(tunnel)
    }
    fn forward(self, inner: Unclaimed<Inner>, way: crate::route::Way) -> Opened {
        Opened::Forward(inner, way, self)
    }
    fn select(choice: &Choice, connector: &ProxyConnector, proxy: &Proxy) -> Decision<Self> {
        choice.select(connector, proxy).clone()
    }
    fn login(&self) -> &Forward {
        self
    }
}

#[cfg(feature = "http-connector")]
pub(crate) enum Opened {
    Target(Tunnel),
    Forward(Unclaimed<Inner>, crate::route::Way, Forward),
}
/// The stream comes first, so that it is dropped before the login is let go of: another
/// connection can try the password from then on.
enum Reached<F> {
    Target(Unclaimed<Inner>),
    Forward(Unclaimed<Inner>, F),
}

/// Effective connection budgets, including any builder overrides.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ConnectorSettings {
    pub timeout: straumr_base::time::Timeout,
    pub keepalive: straumr_base::time::Timeout,
    pub limits: Limits,
    pub down_ttl: straumr_base::time::Timeout,
    pub socks_addresses: usize,
    pub login_backoff: straumr_base::time::Timeout,
}

#[cfg(feature = "system-trust")]
fn copy_trust_error(error: &std::io::Error) -> std::io::Error {
    if let Some(roots) = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<straumr_pki::RootsError>())
    {
        return roots.clone().into();
    }
    std::io::Error::new(error.kind(), error.to_string())
}

/// Publish one success. Wait for a concurrent attempt without holding a
/// ranked lock over filesystem work. Waiters share a failure, but a
/// later call can retry. The loader retains the original error.
#[cfg(feature = "system-trust")]
type TrustAttempt = OnceLock<std::io::Result<()>>;

#[cfg(feature = "system-trust")]
struct FirstTrust<T> {
    value: OnceLock<T>,
    attempt: crate::locks::TrustLoadLock<Option<Arc<TrustAttempt>>>,
}

#[cfg(feature = "system-trust")]
impl<T> FirstTrust<T> {
    const fn new() -> Self {
        Self {
            value: OnceLock::new(),
            attempt: crate::locks::TrustLoadLock::new(None),
        }
    }

    fn get(&self, load: impl Fn() -> std::io::Result<T>) -> std::io::Result<&T> {
        loop {
            if let Some(value) = self.value.get() {
                return Ok(value);
            }
            let attempt = {
                let mut slot = self.attempt.lock();
                if slot.as_ref().is_some_and(|attempt| attempt.get().is_some()) {
                    *slot = None;
                }
                Arc::clone(slot.get_or_insert_with(Default::default))
            };
            let mut original = None;
            // A logger may need this connector itself. Publish first.
            let result = straumr_diagnostics::told_after(|| {
                attempt.get_or_init(|| {
                    if self.value.get().is_some() {
                        return Ok(());
                    }
                    match load() {
                        Ok(value) => {
                            drop(self.value.set(value));
                            Ok(())
                        }
                        Err(error) => {
                            let shared = copy_trust_error(&error);
                            original = Some(error);
                            Err(shared)
                        }
                    }
                })
            });
            if let Err(error) = result {
                return Err(original.unwrap_or_else(|| copy_trust_error(error)));
            }
        }
    }
}

impl ProxyConnector {
    /// Snapshot of the budgets used by this connector.
    pub fn settings(&self) -> ConnectorSettings {
        ConnectorSettings {
            timeout: self.timeout,
            keepalive: self.keepalive,
            limits: self.limits,
            down_ttl: self.down_ttl,
            socks_addresses: self.socks_addresses.get(),
            login_backoff: self.login_backoff,
        }
    }

    /// The one of this process, for the proxy settings of the environment and the system
    /// ([`Resolver::default`]). Every call gives a clone of the same connector, so what one
    /// part of the program learns of a refused login or of a proxy that is down holds for
    /// all of them. It trusts the roots that are compiled in, see [`TlsPolicy::default`].
    ///
    /// The environment is read by the first call, and never again. The settings of the
    /// system are read again as they age.
    ///
    /// [`Self::clear_refusals`] is for the whole process here. Whoever wants to be the
    /// only one to decide about that makes one connector with [`Self::new`] and
    /// hands out clones of it.
    pub fn shared() -> Self {
        static SHARED: OnceLock<ProxyConnector> = OnceLock::new();
        if let Some(shared) = SHARED.get() {
            return shared.clone();
        }
        // A logger can want this one for its own lookup.
        straumr_diagnostics::told_after(|| {
            SHARED.get_or_init(|| ProxyConnector::new(Resolver::default()))
        })
        .clone()
    }

    /// The same as [`Self::shared`], with the trust of this machine for proxies, origins and
    /// the servers of PAC scripts alike, see [`Trust::system`](straumr_tls::tls::Trust::system).
    /// It has the settings in common with that one, and the scripts that this crate fetches for
    /// itself.
    ///
    /// Where the trust is a bundle of roots, this reads it, and fails if there is none. The
    /// first bundle that could be read is kept for the process. Concurrent callers
    /// wait for that read. After a failure the next caller retries just the trust
    /// load. The environment snapshot survives the failure. Call this at startup
    /// to initialize both eagerly. To read it again, keeping what is known of the proxies:
    ///
    /// ```no_run
    /// use straumr_proxy::straumr_dial::TlsPolicy;
    /// use straumr_proxy::{ProxyConnector, straumr_tls::{straumr_pki::SystemTrust, tls::Trust}};
    ///
    /// # fn main() -> std::io::Result<()> {
    /// let trust = TlsPolicy::with_trust(Trust::system(&SystemTrust::new()?));
    /// let proxies = ProxyConnector::shared().with_tls(trust);
    /// # let _ = proxies;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// With the `pac` feature, `with_pac_tls` does the same for the servers of scripts.
    #[cfg(feature = "system-trust")]
    pub fn shared_system() -> std::io::Result<Self> {
        /// The resolver too, or every call would begin without the scripts.
        static TRUST: FirstTrust<(TlsPolicy, Resolver)> = FirstTrust::new();
        // First, so that the environment is that of the first call even if this fails.
        let shared = Self::shared();
        let (trust, resolver) = TRUST.get(|| {
            let read = straumr_pki::SystemTrust::new()?; // machine trust
            let trust = TlsPolicy::with_trust(straumr_tls::tls::Trust::system(&read));
            #[cfg(feature = "pac")]
            let resolver = shared.resolver.trusting(trust.clone());
            #[cfg(not(feature = "pac"))]
            let resolver = shared.resolver.clone();
            Ok((trust, resolver))
        })?;
        Ok(Self {
            resolver: resolver.clone(),
            ..shared.with_tls(trust.clone())
        })
    }

    /// One with a memory of its own. Make it once, and hand out clones: see
    /// [`ProxyConnector`]. On the clock that the resolver was given, if any.
    pub fn new(resolver: Resolver) -> Self {
        let lists = Arc::clone(resolver.clock());
        let own = resolver.given_clock().cloned();
        Self::on(resolver, lists, own)
    }

    /// `clock` times the connections opened here, and what is remembered of
    /// refused logins and of proxies that are down. The latter outlives a
    /// connection and is shared by every clone, so the clock has to as well.
    ///
    /// Through an `HttpConnector` a connection runs on
    /// the clock of the HTTP client or the WebSocket dialer that asks for it,
    /// this connector's own time limit included.
    pub fn new_with_clock(resolver: Resolver, clock: Arc<dyn Clock>) -> Self {
        Self::on(resolver, Arc::clone(&clock), Some(clock))
    }

    fn on(resolver: Resolver, lists: Arc<dyn Clock>, clock: Option<Arc<dyn Clock>>) -> Self {
        let shared = Shared::new(lists, resolver.network().clone());
        Self {
            clock,
            resolver,
            entropy: Arc::new(straumr_base::entropy::OsRng),
            // Let the proxy report its own timeout before the HTTP client does.
            timeout: straumr_base::time::Timeout::After(
                straumr_dial::socket::DEFAULT_CONNECT_TIMEOUT
                    .saturating_sub(crate::tuning::CONNECT_MARGIN),
            ),
            keepalive: straumr_base::time::Timeout::After(
                straumr_dial::socket::DEFAULT_TCP_KEEPALIVE,
            ),
            limits: Limits::default(),
            down_ttl: straumr_base::time::Timeout::After(crate::tuning::health::DOWN_TTL),
            socks_addresses: std::num::NonZeroUsize::new(crate::tuning::SOCKS_ADDRESSES)
                .expect("positive address limit"),
            login_backoff: straumr_base::time::Timeout::After(crate::tuning::login::LOGIN_BACKOFF),
            proxy_tls: TlsPolicy::default(),
            origin_tls: TlsPolicy::default(),
            provider: None,
            observer: None,
            network: Arc::new(SystemNetwork),
            shared,
            overrides: Overrides::default(),
        }
    }
    /// Make every lookup and every connection of this connector through `network`, also
    /// under an `HttpConnector`. See [`Network`] for what that
    /// covers. What is known of refused logins and of proxies that are down begins anew,
    /// since it was found out on another network. The resolver stays the same.
    ///
    /// Under [`Self::connect_blocking`] only the sockets of [`SystemNetwork`] will do.
    pub fn with_network(mut self, network: Arc<dyn Network>) -> Self {
        self.overrides.network = true;
        self.network = network;
        self.shared = Shared::new(
            Arc::clone(&self.shared.clock),
            self.resolver.network().clone(),
        );
        self
    }
    /// Supplies entropy for tunnel and forwarding Digest authentication.
    pub fn with_entropy(mut self, entropy: Arc<dyn straumr_base::entropy::EntropySource>) -> Self {
        self.overrides.entropy = true;
        self.entropy = entropy;
        self
    }

    /// For everything from the lookup to the open stream, 9 seconds by
    /// default. Under an HTTP client the time between the two does not count, when the
    /// request waits for a connection of others. The login of a request that is forwarded has
    /// as much for itself, on a new connection and on one that is used again. Routes share the time remaining under this and the HTTP deadline: each has
    /// an equal part of it before the next begins, and goes on beside that one.
    /// `straumr_base::time::Timeout::Off` turns it off. If nothing else limits the attempt either,
    /// a route that never answers and never fails is waited for without end,
    /// and the routes after it are not tried.
    pub fn with_timeout(mut self, timeout: straumr_base::time::Timeout) -> Self {
        self.timeout = timeout;
        self
    }
    /// Idle time before TCP probes the peer, 60 seconds by default.
    /// [`straumr_base::time::Timeout::Off`] leaves it to the system. Any other time is rounded and
    /// capped as in `DialOptions::keepalive` of straumr-dial.
    /// An HTTP client's own setting takes precedence.
    ///
    /// ```
    /// use straumr_proxy::{ProxyConnector, Resolver, Timeout};
    ///
    /// let connector = ProxyConnector::new(Resolver::direct()).with_keepalive(Timeout::Off);
    /// ```
    pub fn with_keepalive(mut self, keepalive: straumr_base::time::Timeout) -> Self {
        self.keepalive = keepalive;
        self
    }
    /// Limits for each tunnel handshake, including any reconnections.
    /// See [`Limits::new`]. Forwarded HTTP responses use the client's limits.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }
    /// How long a proxy that did not answer is moved behind other proxies. One that is
    /// silent counts as that after 1.5 seconds, whoever's limit ended the wait. Shorter
    /// waits add up to that for similar or smaller budgets per route, measured
    /// after route lookup, when the connection is begun, before any wait for a login.
    ///
    /// An `http`, `socks4` or `socks4a` proxy that was connected is there and is not moved
    /// for being silent then. If another proxy opens a tunnel to the same target in less time,
    /// that is remembered for as long, and that one is preferred for this target.
    pub fn with_down_ttl(mut self, ttl: straumr_base::time::Timeout) -> Self {
        self.down_ttl = ttl;
        self
    }

    /// How many addresses of an origin a `socks5` proxy is asked for, 4 by default. It is asked
    /// for the next one after a reply that it could not get to the last. If it refuses an
    /// address type, further addresses of that family are skipped and do not count.
    /// A `socks4` proxy is asked for the first IPv4 address alone, since its reply does
    /// not say why it refused.
    pub fn with_socks_addresses(mut self, addresses: std::num::NonZeroUsize) -> Self {
        self.socks_addresses = addresses;
        self
    }

    /// Maximum wait after attempts with a password that is not known to work and
    /// received no verdict.
    pub fn with_login_backoff(mut self, maximum: straumr_base::time::Timeout) -> Self {
        self.login_backoff = maximum;
        self
    }

    /// How TLS peers are authenticated, `https://` proxies and the origins of HTTPS requests
    /// alike. The servers of PAC scripts are a matter of the resolver, which can be shared by
    /// connectors that trust differently.
    pub fn with_tls(self, policy: TlsPolicy) -> Self {
        self.with_proxy_tls(policy.clone()).with_origin_tls(policy)
    }
    /// How an `https://` proxy is authenticated.
    pub fn with_proxy_tls(mut self, policy: TlsPolicy) -> Self {
        self.overrides.proxy_tls = true;
        self.proxy_tls = policy;
        self
    }
    /// How the origin of an HTTPS request is authenticated.
    pub fn with_origin_tls(mut self, policy: TlsPolicy) -> Self {
        self.overrides.origin_tls = true;
        self.origin_tls = policy;
        self
    }
    /// How the servers of PAC scripts are authenticated: [`Resolver::with_pac_tls`] for the
    /// resolver of this connector, which keeps what it knows of logins and of proxies that are
    /// down. [`Self::with_tls`] says nothing about them.
    #[cfg(feature = "pac")]
    pub fn with_pac_tls(mut self, policy: TlsPolicy) -> Self {
        self.resolver = self.resolver.with_pac_tls(policy);
        self
    }
    /// Negotiate and NTLM logins.
    pub fn with_login(mut self, provider: Arc<dyn LoginProvider>) -> Self {
        self.provider = Some(provider);
        self
    }
    /// Called once with every error that `connect` and its variants return. Under an
    /// HTTP client those are the errors of its dials and of the lookups for its requests, and
    /// what keeps a request from being forwarded, a refusal included, even one that reaches the
    /// caller as a response.
    ///
    /// Observation begins once the request has a valid [`Target`]. A URL that cannot
    /// form one fails before lookup, dialing or forwarding, even on a reused connection.
    ///
    /// The observer hears of connect timeouts detected by the connector. The HTTP
    /// request's total timeout can cancel it before it has an error to report. A
    /// route that was given up for another is told of only in
    /// [`ConnectError::others`], or by [`Tunnel::earlier`] if the other worked. That can
    /// be a proxy that refused the login.
    pub fn on_failure(
        mut self,
        observer: impl Fn(&Target, &ConnectError) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }
    pub fn resolver(&self) -> &Resolver {
        &self.resolver
    }
    /// Inspect the resolver snapshot and connector limits without I/O.
    pub fn validate(&self) -> Vec<crate::ConfigIssue> {
        self.check_timeout(self.resolver.validate())
    }
    /// Also check one system settings snapshot. May block and run helpers.
    pub fn validate_with_settings(&self) -> (Vec<crate::ConfigIssue>, crate::LookupResult<()>) {
        let (issues, read) = self.resolver.validate_with_settings();
        (self.check_timeout(issues), read)
    }
    fn check_timeout(&self, mut issues: Vec<crate::ConfigIssue>) -> Vec<crate::ConfigIssue> {
        if self.timeout.is_zero() {
            issues.push(crate::ConfigIssue::ZeroTimeout(
                crate::ConfigOption::Timeout,
            ));
        }
        issues
    }

    /// Allow refused credentials to be sent again, after the user has dealt
    /// with the problem. Attempts holding old entries cannot undo this. That a proxy
    /// asked for Digest is forgotten with them, so that Basic can go out again.
    ///
    /// This is for every clone, and with [`Self::shared`] for the whole process.
    pub fn clear_refusals(&self) {
        self.shared.logins.clear();
    }
    /// How many logins are blocked by refusal or exhausted Digest renewal.
    /// A live count across clones. Active or delayed logins can also pin slots.
    pub fn refusal_count(&self) -> usize {
        self.shared.logins.refusal_count()
    }
    /// Forget only this blocked address and credential pair across all clones.
    /// This permits Basic again. Attempts holding the old entry keep it.
    pub fn clear_refusal(&self, proxy: &Proxy) -> bool {
        self.shared.logins.clear_refusal(proxy)
    }

    /// Fail if [`Self::connect`] would end with a login blocked by a refusal or
    /// exhausted Digest renewal. Nothing is sent to the target or its proxies. Only the
    /// routes are looked up: a proxy can also fail before its login matters. A later connection
    /// looks its route up again and checks for itself. If a `LoginProvider` logs in
    /// as somebody else there, only the proxy can say whether they are needed, and
    /// this does not fail. The connector timeout bounds discovery.
    pub async fn check(&self, target: &Target) -> Connected<()> {
        let clock = self
            .clock
            .clone()
            .unwrap_or_else(|| Driver::Blocking.clock());
        let end = Cutoff::after(clock, self.timeout);
        self.check_routes(target, None, Mode::Tunnel, end, TimeLimit::Connector)
            .await
    }

    pub(crate) async fn check_routes(
        &self,
        target: &Target,
        address: Option<SocketAddr>,
        mode: Mode,
        end: Cutoff,
        limit: TimeLimit,
    ) -> Connected<()> {
        let routes = self.find(target, &end, limit, None).await?;
        let asked = Self::asked(target, address).map_err(ConnectError::lookup)?;
        let (_, _, order) = self.ordered(&asked, &routes, mode, end.left());
        search::check(order, |choice, p| {
            // With no block to explain, a tunnel check need not call a
            // stateful provider that would otherwise see only the dial.
            let error = self.shared.logins.blocked(&Key::configured(p)?)?;
            choice.select(self, p).needs_turn().then_some(error.into())
        })
    }

    fn asked(target: &Target, address: Option<SocketAddr>) -> crate::LookupResult<Target> {
        match address {
            Some(a) => target.at_address(a),
            None => Ok(target.clone()),
        }
    }

    fn ordered<'a>(
        &self,
        asked: &Target,
        routes: &'a [Route],
        mode: Mode,
        left: straumr_base::time::Remaining,
    ) -> (DownList, Reader, Vec<Candidate<'a>>) {
        let down = self.shared.down();
        let reader = self.reader(left, routes);
        let ordered = down.has_winners(asked, reader);
        let mut order = Candidate::list(routes, mode, |_, p, choice| {
            ordered && choice.tunnels(self, p)
        });
        down.order(asked, &mut order, reader);
        (down, reader, order)
    }

    /// `left` is for all of `routes`.
    fn reader(&self, left: straumr_base::time::Remaining, routes: &[Route]) -> Reader {
        let count = attempt::divisor(routes.len());
        Reader {
            ttl: self.down_ttl,
            share: left.timeout().share(count).budget(),
        }
    }

    /// Open a stream to the target on async-io sockets. It works under any
    /// executor. TLS to the origin is up to the caller.
    pub async fn connect(&self, target: &Target) -> std::result::Result<Tunnel, ConnectError> {
        self.tunnel(target, Driver::Blocking, crate::StreamKind::Duplex)
            .await
    }
    /// The same on sockets of the tokio runtime this is called in.
    #[cfg(feature = "tokio")]
    pub async fn connect_tokio(
        &self,
        target: &Target,
    ) -> std::result::Result<Tunnel, ConnectError> {
        self.tunnel(target, Driver::Tokio, crate::StreamKind::Duplex)
            .await
    }
    async fn tunnel(
        &self,
        target: &Target,
        driver: Driver,
        stream_kind: crate::StreamKind,
    ) -> Connected<Tunnel> {
        let clock = self.clock.clone().unwrap_or_else(|| driver.clock());
        let plan = Plan {
            end: Cutoff::after(clock, self.timeout),
            limit: TimeLimit::Connector,
            mode: Mode::Tunnel,
        };
        let means = Means {
            driver,
            context: DialContext::new(DialOptions {
                keepalive: self.keepalive,
                ..DialOptions::default()
            }),
            stream_kind,
        };
        let opened = async {
            let routes = self
                .find(
                    target,
                    &plan.end,
                    plan.limit,
                    Some(means.context.connection()),
                )
                .await?;
            self.open::<std::convert::Infallible>(target, &routes, None, means, plan)
                .await
        };
        self.report(target, opened.await)
    }
    /// The same for blocking code. The socket has no timeouts set. Fails with
    /// [`RouteError::BlockingStream`](crate::RouteError::BlockingStream) if a
    /// [`Network`] has given a stream of its own, which is told nothing.
    pub fn connect_blocking(
        &self,
        target: &Target,
    ) -> std::result::Result<BlockingTunnel, ConnectError> {
        let own = self.clock.as_deref().map(crate::work::check_blocking);
        if let Err(error) = self.resolver.check_blocking().and(own.unwrap_or(Ok(()))) {
            let error = SelectionFailure::Lookup(error).report(None);
            return self.report(target, Err(error));
        }
        // A losing route may own the next lookup permit or root load. Let the
        // search drop every such claim before a synchronous logger can join it.
        let tunnel = straumr_diagnostics::told_after(|| {
            future::block_on(self.tunnel(
                target,
                Driver::Blocking,
                crate::StreamKind::BlockingSocket,
            ))
        })?;
        let way = tunnel.way.clone();
        let blocking = tunnel.into_blocking();
        self.report(target, way.blocking(blocking))
    }

    pub(crate) fn report<T>(&self, target: &Target, result: Connected<T>) -> Connected<T> {
        if let (Err(e), Some(observer)) = (&result, &self.observer) {
            observer(target, e);
        }
        result
    }
    /// What is wrong with a TLS policy, as far as that shows without a target. That for
    /// proxies counts only if one with TLS is known already.
    #[cfg(feature = "http-connector")]
    pub(crate) fn check_policies(&self) -> std::result::Result<(), ConnectFailure> {
        self.origin_tls
            .check()
            .map_err(|e| ConnectFailure::OriginTlsSetup(e.into()))?;
        self.prepare()
    }
    /// Check the TLS policy for statically known HTTPS proxies before dialing.
    /// Standalone tunnels leave origin TLS to their caller. Dynamic routes are
    /// checked when selected. Unlike validation this can invoke policy callbacks.
    pub fn prepare(&self) -> std::result::Result<(), ConnectFailure> {
        if self.resolver.names_https_proxy() {
            self.proxy_tls
                .check()
                .map_err(|e| ConnectFailure::ProxyTlsSetup(e.into()))?;
        }
        Ok(())
    }
    /// The time under a deadline from outside, and whose limit it is.
    #[cfg(feature = "http-connector")]
    pub(crate) fn within(&self, outer: &Cutoff) -> (Cutoff, TimeLimit) {
        Self::capped(outer, self.timeout)
    }
    /// This connector's own time from now, whatever limits it from outside.
    #[cfg(feature = "http-connector")]
    pub(crate) fn lookup_budget(&self, outer: &Cutoff) -> (Cutoff, Cutoff, TimeLimit) {
        Self::budget(outer, self.timeout)
    }
    #[cfg(feature = "http-connector")]
    pub(crate) fn capped(outer: &Cutoff, own: straumr_base::time::Timeout) -> (Cutoff, TimeLimit) {
        let (_, end, limit) = Self::budget(outer, own);
        (end, limit)
    }
    #[cfg(feature = "http-connector")]
    fn budget(outer: &Cutoff, own: straumr_base::time::Timeout) -> (Cutoff, Cutoff, TimeLimit) {
        let (own, end, first) = outer.cap_with_budget(own);
        let limit = match first {
            straumr_base::time::CutoffSource::Added => TimeLimit::Connector,
            straumr_base::time::CutoffSource::Outer => TimeLimit::Caller,
        };
        (own, end, limit)
    }
    /// The routes for a target, in the order of the resolver.
    pub(crate) async fn find(
        &self,
        target: &Target,
        end: &Cutoff,
        limit: TimeLimit,
        connection: Option<straumr_base::ids::ClientConnection>,
    ) -> Connected<Vec<Route>> {
        let lookup = async {
            self.resolver
                .lookup_async(target)
                .await
                .map_err(SelectionFailure::Lookup)
        };
        end.race(lookup, SelectionFailure::Timeout(limit))
            .await
            .map_err(|e| e.report(connection))
    }
    /// `routes` are those of [`Self::find`]. `address` replaces the resolved address of the origin. A proxy is
    /// asked for that address then.
    ///
    /// The first route that opens or fails for good decides. Which one is asked first is up to the resolver
    /// and to what is remembered of proxies, and that can be wrong. So it is only a
    /// preference: a route that opens the connection is used, and one that fails for good
    /// ends the search for those behind it in the resolver's order alone. Whichever comes
    /// before it there and was not asked still is. Otherwise a proxy that was silent once
    /// would leave its targets to another one that refuses them, until it is forgotten.
    ///
    /// The time that is left is shared out in the order of the attempts, see [`Search`], and
    /// a login that one of them has spent stays spent. Neither is made up for.
    pub(crate) async fn open<F: Service>(
        &self,
        target: &Target,
        routes: &[Route],
        address: Option<SocketAddr>,
        means: Means,
        plan: Plan,
    ) -> Connected<F::Opened> {
        let asked = Self::asked(target, address)
            .map_err(|e| SelectionFailure::Lookup(e).report(Some(means.context.connection())))?;
        let (down, reader, order) = self.ordered(&asked, routes, plan.mode, plan.end.left());
        let search = Search::<F>::new(self, &asked, &means, &plan, (down, reader), order);
        search.run().await
    }

    /// `attempt` is what asks, if others can poll it while it has the turn.
    pub(crate) async fn admit(
        &self,
        route: crate::model::ProxyRoute,
        key: &Key,
        attempt: Option<Weak<dyn Helped>>,
    ) -> crate::HandshakeResult<Permit> {
        let logins = &self.shared.logins;
        logins.admit(route, key, self.login_backoff, attempt).await
    }
    /// Until a login could have its turn, which it does not take.
    pub(crate) async fn login_is_free(&self, key: &Key) -> crate::HandshakeResult<()> {
        self.shared.logins.free(key).await
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "system-trust")]
    #[test]
    fn first_trust_serializes_competing_loaders() {
        use std::sync::Barrier;
        let shared = FirstTrust::new();
        let entered = Barrier::new(2);
        let ready = Barrier::new(2);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                shared.get(|| {
                    entered.wait();
                    ready.wait();
                    Ok(17)
                })
            });
            entered.wait();
            ready.wait();
            let second = shared
                .get(|| Err(std::io::ErrorKind::NotFound.into()))
                .unwrap();
            assert!(std::ptr::eq(first.join().unwrap().unwrap(), second));
        });
    }

    #[cfg(feature = "system-trust")]
    #[test]
    fn first_trust_waiter_shares_failure() {
        let shared = FirstTrust::<usize>::new();
        std::thread::scope(|scope| {
            // Wait for the first caller to enter the initializer. Seeing the
            // attempt in the slot alone does not establish who won get_or_init.
            let (loading, started) = std::sync::mpsc::channel();
            let shared = &shared;
            let first = scope.spawn(move || {
                shared.get(|| {
                    loading.send(()).unwrap();
                    while Arc::strong_count(shared.attempt.lock().as_ref().unwrap()) < 3 {
                        std::thread::yield_now();
                    }
                    Err(straumr_pki::RootsError::NoSource.into())
                })
            });
            started.recv().unwrap();
            let second = shared.get(|| panic!("duplicate load"));
            for error in [second.unwrap_err(), first.join().unwrap().unwrap_err()] {
                assert!(matches!(
                    error
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<straumr_pki::RootsError>(),
                    Some(straumr_pki::RootsError::NoSource)
                ));
            }
        });
    }

    #[cfg(feature = "system-trust")]
    #[test]
    fn first_trust_retries_failure_and_shares_success() {
        let shared = super::FirstTrust::new();
        assert!(
            shared
                .get(|| Err(std::io::ErrorKind::NotFound.into()))
                .is_err()
        );
        let first = shared.get(|| Ok(17)).unwrap();
        let again = shared.get(|| panic!("already initialized")).unwrap();
        assert!(std::ptr::eq(first, again));
    }

    #[test]
    fn blocking_setup_preserves_route_and_local_cause() {
        use std::{error::Error as _, io};
        for route in [
            RouteTaken::Direct,
            RouteTaken::Proxy(Proxy::parse("p.test").unwrap().address().clone()),
        ] {
            let way = crate::route::Way {
                route: route.clone(),
                #[cfg(feature = "http-connector")]
                place: crate::logins::test_route(),
                others: Arc::default(),
            };
            let error = way
                .blocking(Err(io::ErrorKind::PermissionDenied.into()))
                .unwrap_err();
            assert_eq!(error.route(), Some(&route));
            assert_eq!(error.error().step(), None);
            assert!(
                error
                    .route_error()
                    .unwrap()
                    .to_string()
                    .contains("blocking I/O")
            );
            assert_eq!(
                error
                    .route_error()
                    .unwrap()
                    .source()
                    .unwrap()
                    .downcast_ref::<io::Error>()
                    .unwrap()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                io::Error::from(error).kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn a_clock_that_blocking_code_cannot_use_is_told_to_the_observer() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        struct OfRuntime(straumr_base::time::TimeSource<Instant>);
        // own clock: it has a runtime's base, and nobody may wait by it.
        impl Clock for OfRuntime {
            fn base(&self) -> straumr_base::time::TimeBase {
                self.0.base()
            }
            fn now(&self) -> Instant {
                *self.0
            }
            fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
                panic!("a wait by the clock of a runtime")
            }
        }
        let clock = Arc::new(OfRuntime(straumr_base::time::TimeSource::runtime(
            crate::testing::monotonic_now(),
        )));
        let heard = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&heard);
        let connector =
            ProxyConnector::new_with_clock(Resolver::direct(), clock).on_failure(move |_, e| {
                assert!(matches!(
                    e.error(),
                    ConnectFailure::Lookup(crate::LookupError::Unsupported(
                        crate::UnsupportedFeature::BlockingClock
                    ))
                ));
                count.fetch_add(1, SeqCst);
            });
        let target = Target::parse("http://o.example/").unwrap();
        assert!(connector.connect_blocking(&target).is_err());
        assert_eq!(heard.load(SeqCst), 1);
    }

    /// What was seen before the change is held against a proxy, or forgiven it, only for those
    /// who began before it.
    #[test]
    fn a_network_change_begins_the_memory_of_proxies_anew() {
        let proxy = Proxy::parse("p.test").unwrap();
        let resolver = Resolver::direct();
        let connector = ProxyConnector::new(resolver.clone()).with_network(Arc::new(SystemNetwork));
        let reader = connector.reader(connector.timeout.budget(), &[Route::Direct]);
        let before = connector.shared.down();
        assert!(before.failed(&proxy, reader));
        assert!(connector.clone().shared.down().holds(&proxy));
        resolver.network_changed();
        let after = connector.shared.down();
        assert!(before.holds(&proxy) && !after.holds(&proxy));
        assert!(after.failed(&proxy, reader));
        before.answered(&proxy);
        assert!(!before.holds(&proxy) && after.holds(&proxy));
        assert!(connector.shared.down().holds(&proxy));
    }

    /// The second proxy is dialled after the change and belongs to the same search.
    #[test]
    fn a_search_keeps_its_memory_across_a_network_change() {
        use network::{Dial, Dialling, Looking, Lookup};
        struct Changes(Resolver);
        impl Network for Changes {
            fn lookup(&self, _: Lookup) -> Looking {
                panic!("an address needs no lookup")
            }
            fn connect(&self, _: Dial) -> Dialling {
                self.0.network_changed();
                let refused = std::io::ErrorKind::ConnectionRefused.into();
                Dialling::local(async move {
                    Err(straumr_dial::socket::DialError::Unreachable(refused))
                })
            }
        }
        let proxies = ["10.0.0.1", "10.0.0.2"].map(|p| Proxy::parse(p).unwrap());
        let resolver = Resolver::routes(proxies.iter().cloned().map(Route::Proxy).collect());
        let connector =
            ProxyConnector::new(resolver.clone()).with_network(Arc::new(Changes(resolver)));
        let before = connector.shared.down();
        let target = Target::parse("http://o.example/").unwrap();
        assert!(future::block_on(connector.connect(&target)).is_err());
        let after = connector.shared.down();
        for proxy in &proxies {
            assert!(before.holds(proxy) && !after.holds(proxy));
        }
    }

    #[test]
    fn check_observes_the_lookup_deadline() {
        let connector = ProxyConnector::new(Resolver::direct())
            .with_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
        let target = Target::parse("http://o.example/").unwrap();
        let error = future::block_on(connector.check(&target)).unwrap_err();
        assert!(matches!(
            error.error(),
            ConnectFailure::LookupTimeout(TimeLimit::Connector)
        ));
    }

    #[cfg(feature = "http-connector")]
    #[test]
    fn check_and_dial_agree_on_which_refusals_count() {
        use straumr_dial::{HttpProtocol, OriginHost, RouteRequirement};
        let clock = straumr_test_support::HandClock::new();
        let first = Proxy::parse("u:p@first.test").unwrap();
        let winner = Proxy::parse("u:p@winner.test").unwrap();
        let routes = vec![
            Route::Proxy(first.clone()),
            Route::Proxy(winner.clone()),
            Route::Direct,
        ];
        let target = Target::parse("http://o.example/").unwrap();
        let c = ProxyConnector::new_with_clock(Resolver::routes(routes.clone()), clock.handle());
        let reader = c.reader(c.timeout.budget(), &routes);
        c.shared
            .down()
            .opened(&target, &winner, [(&first, ())].into_iter(), reader);
        let http = crate::HttpConnector::new(c.clone()).forward_http();
        let mut request = straumr_dial::Target {
            origin: OriginHost::from_url("http://o.example/".parse().unwrap()).unwrap(),
            address: None,
            preferred_protocol: HttpProtocol::Http1,
            context: DialContext::new(Default::default()),
            driver: Driver::Blocking,
            deadline: Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off),
            requirement: RouteRequirement::Any,
        };
        let refuse = |proxy: &Proxy| {
            let key = Key::configured(proxy).unwrap();
            let mut permit =
                future::block_on(c.admit(crate::logins::test_route(), &key, None)).unwrap();
            permit.record(crate::LoginVerdict::Refused);
        };
        refuse(&winner);
        // The earlier candidate still has a chance, even after a winner failed.
        future::block_on(c.check(&target)).unwrap();
        refuse(&first);
        let check = |error: ConnectError, other: bool| {
            assert!(matches!(
                error.error(),
                ConnectFailure::Route(crate::FailedRoute {
                    error: Error::Handshake(H::AuthenticationRejected { remembered: true }),
                    ..
                })
            ));
            assert_eq!(error.route(), Some(&RouteTaken::from(&routes[0])));
            assert_eq!(error.others().len(), usize::from(other));
            if other {
                assert_eq!(error.others()[0].route, RouteTaken::from(&routes[1]));
            }
        };
        // Forwarding has no tunnel winner. The first refusal rules out both later routes.
        check(
            future::block_on(http.check_route(&request)).unwrap_err(),
            false,
        );
        request.requirement = RouteRequirement::Tunnel;
        check(
            future::block_on(http.check_route(&request)).unwrap_err(),
            true,
        );
        check(future::block_on(c.check(&target)).unwrap_err(), true);
        check(future::block_on(c.connect(&target)).unwrap_err(), true);
    }

    #[test]
    fn ordering_and_admission_share_a_provider_decision() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        struct Alternating(AtomicUsize);
        impl LoginProvider for Alternating {
            fn select(&self, _: &Proxy) -> Option<crate::LoginIdentity> {
                if self.0.fetch_add(1, SeqCst) == 0 {
                    Some(crate::LoginIdentity::INDEPENDENT)
                } else {
                    None
                }
            }

            fn start(
                &self,
                _: crate::LoginScheme,
                _: &Proxy,
            ) -> std::result::Result<Box<dyn crate::Exchange>, crate::LoginError> {
                unreachable!()
            }
        }
        let provider = Arc::new(Alternating(AtomicUsize::new(0)));
        let connector = ProxyConnector::new(Resolver::direct())
            .with_login(Arc::<Alternating>::clone(&provider));
        let proxy = Proxy::parse("u:p@p.test").unwrap();
        let choice = Choice::new(Mode::Forward);
        assert!(choice.tunnels(&connector, &proxy));
        let copy = choice.clone();
        let Decision::Tunnel(login) = copy.select(&connector, &proxy) else {
            panic!("provider requires tunnel")
        };
        assert!(matches!(login.gate(), Gate::Deferred(_)));
        assert_eq!(provider.0.load(SeqCst), 1);
        assert!(matches!(
            Choice::new(Mode::Forward).select(&connector, &proxy),
            Decision::Forward(Forward::Password(_))
        ));
    }
    use super::*;
    use crate::RouteTaken;
    use std::time::Instant;

    #[cfg(feature = "http-connector")]
    #[test]
    fn lookup_samples_the_budget_once() {
        struct Tick(
            straumr_base::time::TimeSource<Instant>,
            std::sync::atomic::AtomicUsize,
        );
        // own clock: every reading advances by one second, including the first cap.
        impl Clock for Tick {
            fn base(&self) -> straumr_base::time::TimeBase {
                self.0.base()
            }
            fn now(&self) -> Instant {
                *self.0
                    + Duration::from_secs(
                        self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u64
                    )
            }
            fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
                unreachable!()
            }
        }
        let start = Instant::now();
        let clock = Arc::new(Tick(
            straumr_base::time::TimeSource::new(start),
            Default::default(),
        ));
        let outer = Cutoff::from_engine(
            Arc::clone(&clock) as Arc<dyn Clock>,
            straumr_base::time::Deadline::after(
                clock.base().reading(start),
                Duration::from_millis(1500),
            ),
        );
        let c = ProxyConnector::new(Resolver::direct())
            .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(1)));
        let (own, end, first) = c.lookup_budget(&outer);
        assert_eq!(own.end(), end.end());
        assert!(first == TimeLimit::Connector);
    }

    /// The limit that is first decides whether a timeout is the proxy's.
    #[cfg(feature = "http-connector")]
    #[test]
    fn a_shorter_deadline_from_outside_is_shared() {
        let clock = straumr_test_support::HandClock::new();
        let second = Duration::from_secs(1);
        for (own, outer, limit) in [
            (
                straumr_base::time::Timeout::After(second),
                straumr_base::time::Timeout::After(second * 2),
                TimeLimit::Connector,
            ),
            (
                straumr_base::time::Timeout::After(second),
                straumr_base::time::Timeout::After(second),
                TimeLimit::Connector,
            ),
            (
                straumr_base::time::Timeout::After(second * 2),
                straumr_base::time::Timeout::After(second),
                TimeLimit::Caller,
            ),
            (
                straumr_base::time::Timeout::After(second),
                straumr_base::time::Timeout::Off,
                TimeLimit::Connector,
            ),
            (
                straumr_base::time::Timeout::Off,
                straumr_base::time::Timeout::After(second),
                TimeLimit::Caller,
            ),
            (
                straumr_base::time::Timeout::Off,
                straumr_base::time::Timeout::Off,
                TimeLimit::Connector,
            ),
        ] {
            let c = ProxyConnector::new(Resolver::direct()).with_timeout(own);
            let (end, first) = c.within(&Cutoff::after(clock.handle(), outer));
            assert!(first == limit, "{own:?} {outer:?}");
            assert_eq!(end.left(), own.min(outer).budget());
        }
    }

    #[test]
    fn socks4_without_an_ipv4_destination_leaves_the_configured_direct_route() {
        use network::{Dial, Dialling, Found, Looking, Lookup, NetworkStream};

        struct V6;
        impl Network for V6 {
            fn lookup(&self, ask: Lookup) -> Looking {
                assert_eq!(ask.target(), DialTarget::Origin);
                assert_eq!(ask.host(), "only.test");
                let address = "2001:db8::1".parse().unwrap();
                Looking::local(async move { Ok(Found::Addresses(vec![address])) })
            }

            fn connect(&self, ask: Dial) -> Dialling {
                assert_eq!(ask.target(), DialTarget::Origin);
                let stream = futures_lite::io::Cursor::new(Vec::<u8>::new());
                Dialling::local(async move { Ok(NetworkStream::new(stream)) })
            }
        }

        for (scheme, host) in [
            ("socks4", "2001:db8::1"),
            ("socks4a", "2001:db8::1"),
            ("socks4", "only.test"),
        ] {
            let proxy = Proxy::parse(&format!("{scheme}://p.test")).unwrap();
            let target = Target::new("http", host, 80).unwrap();
            let routes = vec![Route::Proxy(proxy.clone()), Route::Direct];
            let connector =
                ProxyConnector::new(Resolver::routes(routes)).with_network(Arc::new(V6));
            let tunnel = future::block_on(connector.connect(&target)).unwrap();
            assert_eq!(tunnel.route(), &RouteTaken::Direct);
            let [failed] = tunnel.earlier() else {
                panic!("expected just the SOCKS route before DIRECT");
            };
            assert_eq!(failed.route, RouteTaken::Proxy(proxy.address().clone()));
            assert!(matches!(
                failed.error,
                Error::Handshake(H::Unsupported(crate::Incompatibility::Ipv6ThroughSocks4))
            ));
            assert!(!connector.shared.down().holds(&proxy));
        }
    }

    /// The proxy listens on the second address of its name only. The time ends
    /// behind each reading of the clock in turn, until it was the network that was
    /// waited for and the second address was never tried.
    #[test]
    fn a_proxy_with_an_untried_address_stays_up() {
        use std::{net::TcpListener, sync::Mutex};
        struct Jump {
            start: straumr_base::time::TimeSource<Instant>,
            reads: Mutex<usize>,
            at: usize,
        }
        // own clock: a sleep is over at once if its time has come, and never otherwise.
        impl Clock for Jump {
            fn base(&self) -> straumr_base::time::TimeBase {
                self.start.base()
            }
            fn now(&self) -> Instant {
                let mut reads = self.reads.lock().unwrap();
                *reads += 1;
                let passed = if *reads > self.at { 11 } else { 0 };
                *self.start + Duration::from_secs(passed)
            }
            fn sleep_until(&self, end: Instant) -> straumr_base::time::Sleep {
                if self.now() >= end {
                    Box::pin(std::future::ready(()))
                } else {
                    Box::pin(std::future::pending())
                }
            }
        }
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        // `localhost` is 127.0.0.1 and then ::1, without a lookup.
        let (_first, second) = loop {
            let first = straumr_test_support::ClosedPort::new();
            match TcpListener::bind(("::1", first.address().port())) {
                Ok(second) => break (first, second),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(e) => panic!("no IPv6 loopback address: {e}"),
            }
        };
        let (tx, seen) = std::sync::mpsc::channel();
        // Closed without a reply, so that no attempt waits for one.
        let second = straumr_test_support::Server::serial(second, move |peer| {
            if let Ok(from) = peer.peer_addr() {
                let _sent = tx.send(from);
            }
        });
        let target = Target::new("x", "127.0.0.1", origin.local_addr().unwrap().port()).unwrap();
        let proxy = Proxy::parse(&format!("http://localhost:{}", second.address().port())).unwrap();
        let untried = (1..60).any(|at| {
            let routes = vec![Route::Proxy(proxy.clone()), Route::Direct];
            let mut c = ProxyConnector::new(Resolver::routes(routes))
                .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(10)));
            c.clock = Some(Arc::new(Jump {
                start: straumr_base::time::TimeSource::new(crate::testing::monotonic_now()),
                reads: Mutex::default(),
                at,
            }));
            let opened = future::block_on(c.connect(&target));
            // Connections are served in order: any earlier one is the proxy's.
            let own = std::net::TcpStream::connect(second.address()).unwrap();
            let own = own.local_addr().unwrap();
            let tried = std::iter::from_fn(|| seen.recv().ok())
                .take_while(|from| *from != own)
                .count();
            // The next route would have been tried if there was time for it.
            let retried = |e: ConnectError| e.route().is_none() && e.others().len() == 1;
            let untried = opened.err().is_some_and(retried) && tried == 0;
            assert!(!untried || !c.shared.down().holds(&proxy), "{at}");
            untried
        });
        assert!(untried, "the time never ended between the two addresses");
    }
}
