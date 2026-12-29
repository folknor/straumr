//! Takes a target through its routes to an open stream.
use crate::{
    ConnectError, ConnectStep, DialStep, DialTarget, Error, Handshake, Limits, LoginProvider,
    Network, Proxy, Resolver, Result, Route, RouteTaken, SystemNetwork, Target, TimeLimit,
    TlsPolicy,
    down::{DownList, Reader, Tunnels},
    drive::Progress,
    forward::{Forward, Mode},
    host::bare,
    logins::{Helped, Logins, Permit},
    network::Means,
    socket::Driver,
    unclaimed::Unclaimed,
};
use futures_lite::future;
use std::{
    fmt,
    net::SocketAddr,
    sync::{Arc, OnceLock, Weak, atomic::Ordering::Relaxed},
    time::Duration,
};
use straumr_http::{Clock, Cutoff, DialContext, DialOptions, Socks5Reply, SocksReply};

mod attempt;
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
use proxy_tls::{Heard, fault};
use report::selection_failure;
use search::Search;
use tunnel::Inner;
pub use tunnel::{BlockingTunnel, Tunnel};
use verdict::Reach;

/// Ordering, admission and execution share the provider's first answer.
#[derive(Clone, Default)]
struct Choice(Arc<OnceLock<Option<crate::auth::Selected>>>);
impl Choice {
    fn select(&self, connector: &ProxyConnector, proxy: &Proxy) -> Option<crate::auth::Selected> {
        self.0
            .get_or_init(|| crate::auth::provider_for(proxy, connector.provider.clone()))
            .clone()
    }
}
fn needs_password_gate(provider: Option<&crate::auth::Selected>) -> bool {
    provider.is_none_or(|selected| selected.configured)
}

type Observer = dyn Fn(&Target, &ConnectError) + Send + Sync;
type Connected<T> = std::result::Result<T, ConnectError>;
/// Both lists keep the one clock they were made with. An attempt can be on
/// any other, which nobody else could compare with.
struct Shared {
    clock: Arc<dyn Clock>,
    logins: Logins,
    down: DownList,
}
impl Shared {
    fn new(clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            logins: Logins::new(Arc::clone(&clock)),
            down: DownList::new(Arc::clone(&clock)),
            clock,
        })
    }
}

/// Opens connections along the routes a `Resolver` chooses.
///
/// Make one and share it between clients and between reconnects. It remembers which
/// logins were refused until [`Self::clear_refusal`] or [`Self::clear_refusals`],
/// and which proxies are down.
/// Clones have that memory in common. With one made anew for each attempt, a wrong
/// password goes out every time, which can lock the account.
///
/// [`Self::shared`] gives the whole process one that follows the system. One from
/// [`Self::new`] has a memory of its own. There is no `Default`, which would not say
/// which of the two it is.
///
/// The next route is tried only when a proxy has not answered: no connection or
/// not a byte, TLS included. One that is only silent when its part of the time is over is
/// still waited for beside the next, and the first to open is used. A refusal, a broken
/// reply and a proxy that fails to authenticate itself are final. Only a proxy that was
/// passed over for that one, because it had not answered before, still gets its turn then.
#[derive(Clone)]
pub struct ProxyConnector {
    pub(crate) entropy: Arc<dyn straumr_crypto::rng::EntropySource>,
    /// Of the connections opened here. An HTTP client brings its own.
    clock: Option<Arc<dyn Clock>>,
    resolver: Resolver,
    timeout: Duration,
    keepalive: Duration,
    limits: Limits,
    down_ttl: Duration,
    socks_addresses: std::num::NonZeroUsize,
    login_backoff: Duration,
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

pub(crate) enum Opened {
    Target(Tunnel),
    Forward(Unclaimed<Inner>, crate::route::Way, Forward),
}
/// The stream comes first, so that it is dropped before the login is let go of: another
/// connection can try the password from then on.
enum Reached {
    Target(Unclaimed<Inner>),
    Forward(Unclaimed<Inner>, Forward),
}

/// Effective connection budgets, including any builder overrides.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ConnectorSettings {
    pub timeout: Duration,
    pub keepalive: Duration,
    pub limits: Limits,
    pub down_ttl: Duration,
    pub socks_addresses: usize,
    pub login_backoff: Duration,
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
        let mut events = straumr_diagnostics::PendingEvents::default();
        let shared = SHARED.get_or_init(|| {
            let make = || ProxyConnector::new(Resolver::default());
            let (made, told) = straumr_diagnostics::gather(make);
            events = told;
            made
        });
        // Not in there: a logger can want this one for its lookup.
        events.deliver();
        shared.clone()
    }

    /// The same as [`Self::shared`], with the trust of this machine for proxies, origins and
    /// the servers of PAC scripts alike, see [`Trust::system`](straumr_tls::tls::Trust::system).
    /// It has the settings in common with that one, and the scripts that this crate fetches for
    /// itself.
    ///
    /// Where the trust is a bundle of roots, this reads it, and fails if there is none. The
    /// first bundle that could be read is kept for the process. After a failure the next call
    /// tries again. To read it again, keeping what is known of the proxies:
    ///
    /// ```no_run
    /// use straumr_proxy::{ProxyConnector, TlsPolicy, straumr_tls::{SystemTrust, tls::Trust}};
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
        static TRUST: OnceLock<(TlsPolicy, Resolver)> = OnceLock::new();
        // First, so that the environment is that of the first call even if this fails.
        let shared = Self::shared();
        let (trust, resolver) = if let Some(trust) = TRUST.get() {
            trust
        } else {
            // Nobody waits for this. If several read it, all use what the first one got.
            let read = straumr_tls::SystemTrust::new()?; // machine trust
            TRUST.get_or_init(|| {
                let trust = TlsPolicy::with_trust(straumr_tls::tls::Trust::system(&read));
                #[cfg(feature = "pac")]
                let resolver = shared.resolver.trusting(trust.clone());
                #[cfg(not(feature = "pac"))]
                let resolver = shared.resolver.clone();
                (trust, resolver)
            })
        };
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
        Self {
            clock,
            resolver,
            entropy: Arc::new(straumr_crypto::rng::OsRng),
            // Let the proxy report its own timeout before the HTTP client does.
            timeout: straumr_http::socket::DEFAULT_CONNECT_TIMEOUT
                .saturating_sub(crate::tuning::CONNECT_MARGIN),
            keepalive: straumr_http::socket::DEFAULT_TCP_KEEPALIVE,
            limits: Limits::default(),
            down_ttl: crate::tuning::DOWN_TTL,
            socks_addresses: std::num::NonZeroUsize::new(crate::tuning::SOCKS_ADDRESSES)
                .expect("positive address limit"),
            login_backoff: crate::tuning::LOGIN_BACKOFF,
            proxy_tls: TlsPolicy::default(),
            origin_tls: TlsPolicy::default(),
            provider: None,
            observer: None,
            network: Arc::new(SystemNetwork),
            shared: Shared::new(lists),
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
        self.shared = Shared::new(Arc::clone(&self.shared.clock));
        self
    }
    /// Supplies entropy for tunnel and forwarding Digest authentication.
    pub fn with_entropy(mut self, entropy: Arc<dyn straumr_crypto::rng::EntropySource>) -> Self {
        self.overrides.entropy = true;
        self.entropy = entropy;
        self
    }

    /// For everything from the lookup to the open stream, 9 seconds by
    /// default. Under an HTTP client the time between the two does not count, when the
    /// request waits for a connection of others. The login of a request that is forwarded has
    /// as much for itself, on a new connection and on one that is used again. Routes share the time remaining under this and the HTTP deadline: each has
    /// an equal part of it before the next begins, and goes on beside that one.
    /// `Duration::MAX` turns it off. If nothing else limits the attempt either,
    /// a route that never answers and never fails is waited for without end,
    /// and the routes after it are not tried.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
    /// Idle time before TCP probes the peer, 60 seconds by default. `None` and
    /// [`Duration::MAX`] leave it to the system. Any other time is rounded and
    /// capped as in `Config::dial.keepalive` of straumr-http.
    /// An HTTP client's own setting takes precedence.
    pub fn with_keepalive(mut self, keepalive: Duration) -> Self {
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
    pub fn with_down_ttl(mut self, ttl: Duration) -> Self {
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
    pub fn with_login_backoff(mut self, maximum: Duration) -> Self {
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
    /// This includes connect timeouts detected by the connector. The HTTP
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
    pub fn validate_with_settings(&self) -> (Vec<crate::ConfigIssue>, Result<()>) {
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

    /// Fail if [`Self::connect`] would end with a proxy that has refused the credentials
    /// before, by what is known of the routes for this target. Nothing is sent, and only the
    /// routes are looked up: a proxy can also fail before its login matters. A later connection
    /// looks its route up again and checks for itself. If a `LoginProvider` logs in
    /// as somebody else there, only the proxy can say whether they are needed, and
    /// this does not fail. An HTTP client can have less time than this connector, and
    /// then other proxies count as down for it. That the time is up is no failure here.
    pub async fn check(&self, target: &Target) -> std::result::Result<(), ConnectError> {
        let clock = self.clock.clone();
        let clock = clock.unwrap_or_else(|| Driver::Blocking.clock());
        let end = Cutoff::after(clock, self.timeout);
        let lookup = self.resolver.lookup_async(target).await;
        let routes = lookup.map_err(ConnectError::without_route)?;
        let reader = self.reader(end.left(), &routes);
        let tunnels = Tunnels::new(target, &routes, |_, _| true);
        let order = self.shared.down.order(&tunnels, reader);
        let mut refused = None;
        for i in order {
            // As in `open`, a refusal leaves those that come before in the list.
            if refused.is_some_and(|last| i > last) {
                continue;
            }
            match &routes[i] {
                Route::Proxy(p)
                    if self.shared.logins.refused(p)
                        && needs_password_gate(
                            crate::auth::provider_for(p, self.provider.clone()).as_ref(),
                        ) =>
                {
                    refused = Some(i);
                }
                _ => return Ok(()),
            }
        }
        let Some(refused) = refused else {
            return Ok(());
        };
        let error = Error::REMEMBERED;
        let route = RouteTaken::from(&routes[refused]);
        Err(ConnectError::new(error, Some(route), Arc::default()))
    }

    /// `left` is for all of `routes`.
    fn reader(&self, left: Duration, routes: &[Route]) -> Reader {
        let count = attempt::divisor(routes.len()).get();
        Reader {
            ttl: self.down_ttl,
            share: left / count,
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
            shared_out: false,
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
            self.open(target, &routes, None, means, plan).await
        };
        self.report(
            target,
            opened.await.and_then(|opened| match opened {
                Opened::Target(t) => Ok(t),
                Opened::Forward(_, way, _) => {
                    Err(way.failed(Error::Internal(crate::Invariant::UnexpectedForward)))
                }
            }),
        )
    }
    /// The same for blocking code. The socket has no timeouts set. Fails with
    /// [`UnsupportedFeature::BlockingStream`](crate::UnsupportedFeature::BlockingStream) if a
    /// [`Network`] has given a stream of its own, which is told nothing.
    pub fn connect_blocking(
        &self,
        target: &Target,
    ) -> std::result::Result<BlockingTunnel, ConnectError> {
        // A losing route may own the next lookup permit or root load. Let the
        // search drop every such claim before a synchronous logger can join it.
        let (tunnel, events) = straumr_diagnostics::gather(|| {
            future::block_on(self.tunnel(
                target,
                Driver::Blocking,
                crate::StreamKind::BlockingSocket,
            ))
        });
        events.deliver();
        let tunnel = tunnel?;
        let way = tunnel.way.clone();
        let blocking = tunnel.into_blocking();
        self.report(target, blocking.map_err(|e| way.failed(Error::Io(e))))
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
    pub(crate) fn check_policies(&self) -> Result<()> {
        self.origin_tls.check().map_err(Error::OriginTlsSetup)?;
        self.prepare()
    }
    /// Check the TLS policy for statically known HTTPS proxies before dialing.
    /// Standalone tunnels leave origin TLS to their caller. Dynamic routes are
    /// checked when selected. Unlike validation this can invoke policy callbacks.
    pub fn prepare(&self) -> Result<()> {
        if self.resolver.names_https_proxy() {
            self.proxy_tls.check().map_err(Error::ProxyTlsSetup)?;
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
        let own = Cutoff::after(Arc::clone(outer.clock()), self.timeout);
        if own.end() <= outer.end() {
            (own.clone(), own, TimeLimit::Connector)
        } else {
            (own, outer.clone(), TimeLimit::Caller)
        }
    }
    #[cfg(feature = "http-connector")]
    pub(crate) fn capped(outer: &Cutoff, own: Duration) -> (Cutoff, TimeLimit) {
        let (end, first) = outer.cap(own);
        let limit = match first {
            straumr_time::CutoffSource::Added => TimeLimit::Connector,
            straumr_time::CutoffSource::Outer => TimeLimit::Caller,
        };
        (end, limit)
    }
    /// The routes for a target, in the order of the resolver.
    pub(crate) async fn find(
        &self,
        target: &Target,
        end: &Cutoff,
        limit: TimeLimit,
        connection: Option<straumr_diagnostics::ClientConnection>,
    ) -> Connected<Vec<Route>> {
        let lookup = self.resolver.lookup_async(target);
        // A late poll of the lookup could start more work. Only Attempt::run
        // needs a final poll to learn whether a proxy answered.
        let late = Error::Timeout {
            step: ConnectStep::Routes,
            limit,
            shared_out: false,
        };
        let routes = end.race(lookup, late).await;
        routes.map_err(|e| selection_failure(connection, e, None))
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
    pub(crate) async fn open(
        &self,
        target: &Target,
        routes: &[Route],
        address: Option<SocketAddr>,
        means: Means,
        plan: Plan,
    ) -> Connected<Opened> {
        let asked = match address {
            Some(a) => target
                .at_address(a)
                .map_err(|e| selection_failure(Some(means.context.connection()), e, None))?,
            None => target.clone(),
        };
        let down = &self.shared.down;
        let reader = self.reader(plan.end.left(), routes);
        let ordered = down.has_winners(&asked, reader);
        let choices: Vec<_> = routes.iter().map(|_| Choice::default()).collect();
        let tunnels = Tunnels::new(&asked, routes, |i, proxy| {
            ordered
                && plan
                    .mode
                    .tunnels(proxy, || choices[i].select(self, proxy).is_some())
        });
        let order = down.order(&tunnels, reader);
        let search = Search::new(
            self,
            &asked,
            &means,
            &plan,
            reader,
            (routes, order, choices),
        );
        search.run().await
    }

    async fn direct(
        &self,
        attempt: &Arc<Attempt>,
        target: &Target,
        means: &Means,
    ) -> Result<Reached> {
        let peer = (&*target.host(), target.port());
        let network = self.network.as_ref();
        let stream = attempt.dial(network, DialTarget::Origin, peer, means);
        Ok(Reached::Target(Unclaimed::new(Inner::Plain(stream.await?))))
    }

    /// `attempt` is what asks, if others can poll it while it has the turn.
    pub(crate) async fn admit(
        &self,
        route: straumr_diagnostics::ProxyRoute,
        proxy: &Proxy,
        attempt: Option<Weak<dyn Helped>>,
    ) -> Result<Option<Permit>> {
        let logins = &self.shared.logins;
        logins
            .admit(route, proxy, self.login_backoff, attempt)
            .await
    }
    /// Until a login could have its turn, which it does not take.
    pub(crate) async fn login_is_free(&self, proxy: &Proxy) -> Result<()> {
        self.shared.logins.free(proxy).await
    }

    async fn via_proxy(
        &self,
        means: &Means,
        mode: Mode,
        choice: Choice,
        seen: &AttemptProgress,
        own: Weak<dyn Helped>,
    ) -> Result<Reached> {
        let attempt = Arc::clone(&seen.attempt);
        let (proxy, target) = (&seen.proxy, &seen.target);
        let admit = || self.admit(seen.place, proxy, Some(Weak::clone(&own)));
        attempt.start(ConnectStep::Login)?;
        let provider = choice.select(self, proxy);
        if let Some(forward) = mode.prepare(self, proxy, provider.as_ref()).await? {
            let io = self.reach(means, seen).await?;
            return Ok(Reached::Forward(io, forward));
        }
        seen.tunnel.store(true, Relaxed);
        // As the handshake sends it: a mapped address goes out as the IPv4 one it stands for.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Family {
            V4,
            V6,
        }
        let family = |ip: std::net::IpAddr| {
            if ip.to_canonical().is_ipv4() {
                Family::V4
            } else {
                Family::V6
            }
        };
        let mut addresses = Vec::new().into_iter();
        let mut current = if proxy.scheme().resolves_locally() && target.ip().is_none() {
            let peer = (&*bare(&target.host), target.port());
            let (first, rest) = attempt
                .socks_destination(self.network.as_ref(), peer, means)
                .await?
                .split();
            addresses = rest;
            attempt.start(ConnectStep::Login)?;
            let address = if matches!(proxy.scheme().protocol(), crate::proxy::Protocol::Socks4(_))
                && family(first.ip()) != Family::V4
            {
                addresses
                    .find(|address| family(address.ip()) == Family::V4)
                    .ok_or(Error::Unsupported(
                        crate::UnsupportedFeature::Ipv6ThroughSocks4,
                    ))?
            } else {
                first
            };
            target.at_address(address)?
        } else {
            target.clone()
        };
        // A provider that logs in as somebody else needs none, unless the proxy wants
        // something that only the credentials can answer.
        let mut permit = if !needs_password_gate(provider.as_ref()) {
            None
        } else {
            admit().await?
        };
        let nonces = match &permit {
            Some(permit) => permit.nonces(),
            None => match self.shared.logins.nonces(proxy) {
                Ok(history) => history,
                // Only an independent provider can defer admission. A later
                // request for the configured identity still needs a permit.
                Err(Error::LoginCapacity) if !needs_password_gate(provider.as_ref()) => {
                    Arc::default()
                }
                Err(error) => return Err(error),
            },
        };
        let mut tried = 1;
        let mut rejected_family = None;
        loop {
            // Before the request is made: that can use up a Digest nonce count.
            attempt.start(ConnectStep::Login)?;
            // The connection before gave up its turn, and the proxy can ask this one
            // for the password.
            if tried > 1 && permit.as_ref().is_some_and(|p| !p.has_turn()) {
                permit = admit().await?;
                attempt.start(ConnectStep::Login)?;
            }
            let mut handshake = Handshake::selected(
                proxy,
                &current,
                self.limits,
                provider.clone(),
                Arc::clone(&self.entropy),
                Arc::clone(&nonces),
            )?;
            let result = loop {
                let mut tunnel = self.reach(means, seen).await?;
                let io = tunnel.get_mut();
                match negotiate(io, &mut handshake, seen, &mut permit, admit).await {
                    Ok(Progress::Open) => break Ok(tunnel),
                    Ok(Progress::Reconnect) => handshake.reconnected()?,
                    Err(e) => break Err(e),
                }
            };
            // Version 4 has one refusal for everything, which says too little.
            let Err(Error::Socks(reply @ SocksReply::V5(code))) = result else {
                return result.map(Reached::Target);
            };
            match code {
                Socks5Reply::NETWORK_UNREACHABLE
                | Socks5Reply::HOST_UNREACHABLE
                | Socks5Reply::CONNECTION_REFUSED
                | Socks5Reply::TTL_EXPIRED => {}
                // Only two families. A second such refusal rules out both.
                Socks5Reply::ADDRESS_TYPE_UNSUPPORTED if rejected_family.is_none() => {
                    rejected_family = current.ip().map(family);
                }
                _ => return Err(Error::Socks(reply)),
            }
            *seen.refusal.lock() = Some(reply);
            if tried == self.socks_addresses.get() {
                return Err(Error::Socks(reply));
            }
            let Some(next) = addresses.find(|a| Some(family(a.ip())) != rejected_family) else {
                return Err(Error::Socks(reply));
            };
            tried += 1;
            current = target.at_address(next)?;
        }
    }
    /// A stream to the proxy itself.
    async fn reach(&self, means: &Means, seen: &AttemptProgress) -> Result<Unclaimed<Inner>> {
        let proxy = &seen.proxy;
        let host = bare(&proxy.address.host);
        let offer: &[&[u8]] = &[straumr_tls::ALPN_HTTP_11];
        // Built before the proxy is dialled, so a TLS setting that cannot be
        // used (roots that fail to load, a failing factory) reaches nobody
        // and is final.
        let attempt = Arc::clone(&seen.attempt);
        let session = if proxy.scheme().secure() {
            attempt.start(ConnectStep::ProxyTls)?;
            let session = self.proxy_tls.client(&host, offer).await;
            Some(session.map_err(Error::ProxyTlsSetup)?)
        } else {
            None
        };
        attempt.start(ConnectStep::Dial(DialTarget::Proxy, DialStep::Lookup))?;
        // Not when the attempt began: many can have waited one after the other for a turn
        // with the login, and what one found out counts for the next.
        let wait = seen.down.before(proxy, seen.reader.share);
        // That of the last connection ends outside of the lock, since it takes another one.
        let last = seen.wait.lock().replace(wait);
        drop(last);
        seen.heard.store(false, Relaxed);
        seen.reach.advance(Reach::Dialing);
        let (network, peer) = (self.network.as_ref(), (&*host, proxy.port()));
        let socket = attempt
            .dial(network, DialTarget::Proxy, peer, means)
            .await?;
        let Some(session) = session else {
            // The greeting of SOCKS 5 names no target, so who is silent on that is silent
            // to everybody. With the others there is nothing to tell a proxy by between
            // its connection and its answer for a target.
            if !matches!(proxy.scheme().protocol(), crate::proxy::Protocol::Socks5(_)) {
                seen.reach.advance(Reach::ProxyReady);
                seen.no_longer_down();
            }
            return Ok(Unclaimed::new(Inner::Plain(socket)));
        };
        attempt.start(ConnectStep::ProxyTls)?;
        let socket = Heard {
            socket,
            first_byte: Some(Arc::clone(&seen.reach)),
            handshake: Some(Arc::clone(&seen.attempt)),
        };
        match session.open(socket).await {
            Ok(mut tls) => {
                tls.get_mut().handshake = None;
                // First, since an observer can take its time: whoever judges the attempt
                // meanwhile must not take the proxy to be silent.
                seen.answered();
                // Also if it is too late, or another route is used. This is about the proxy.
                if let Some(info) = tls.connection().handshake_info() {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyTlsEstablished {
                        route: seen.place,
                        handshake: info.diagnostic(),
                    });
                }
                Ok(Unclaimed::new(Inner::Tls(Box::new(tls))))
            }
            Err(source) => Err(Error::ProxyTls {
                fault: fault(&source),
                source,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ordering_and_admission_share_a_provider_decision() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        struct Alternating(AtomicUsize);
        impl LoginProvider for Alternating {
            fn wants(&self, _: &Proxy) -> bool {
                self.0.fetch_add(1, SeqCst) == 0
            }
            fn uses_credentials(&self, _: &Proxy) -> bool {
                false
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
        let connector = ProxyConnector::new(Resolver::direct()).with_login(provider.clone());
        let proxy = Proxy::parse("p.test").unwrap();
        let choice = Choice::default();
        assert!(Mode::Forward.tunnels(&proxy, || choice.select(&connector, &proxy).is_some()));
        assert!(!needs_password_gate(
            choice.clone().select(&connector, &proxy).as_ref()
        ));
        assert_eq!(provider.0.load(SeqCst), 1);
        assert!(Choice::default().select(&connector, &proxy).is_none());
    }
    use super::*;
    use std::time::Instant;

    #[cfg(feature = "http-connector")]
    #[test]
    fn lookup_samples_the_budget_once() {
        struct Tick(Instant, std::sync::atomic::AtomicUsize);
        // own clock: every reading advances by one second, including the first cap.
        impl Clock for Tick {
            fn now(&self) -> Instant {
                self.0 + Duration::from_secs(self.1.fetch_add(1, Relaxed) as u64)
            }
            fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
                unreachable!()
            }
        }
        let start = Instant::now();
        let clock = Arc::new(Tick(start, Default::default()));
        let outer = Cutoff::from_engine(
            clock,
            straumr_time::Deadline::after(start, Duration::from_millis(1500)),
        );
        let c = ProxyConnector::new(Resolver::direct()).with_timeout(Duration::from_secs(1));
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
            (second, second * 2, TimeLimit::Connector),
            (second, second, TimeLimit::Connector),
            (second * 2, second, TimeLimit::Caller),
            (second, Duration::MAX, TimeLimit::Connector),
            (Duration::MAX, second, TimeLimit::Caller),
            (Duration::MAX, Duration::MAX, TimeLimit::Connector),
        ] {
            let c = ProxyConnector::new(Resolver::direct()).with_timeout(own);
            let (end, first) = c.within(&Cutoff::after(clock.handle(), outer));
            assert!(first == limit, "{own:?} {outer:?}");
            assert_eq!(end.left(), own.min(outer));
        }
    }

    /// The proxy listens on the second address of its name only. The time ends
    /// behind each reading of the clock in turn, until it was the network that was
    /// waited for and the second address was never tried.
    #[test]
    fn a_proxy_with_an_untried_address_stays_up() {
        use std::{net::TcpListener, sync::Mutex};
        struct Jump {
            start: Instant,
            reads: Mutex<usize>,
            at: usize,
        }
        // own clock: a sleep is over at once if its time has come, and never otherwise.
        impl Clock for Jump {
            fn now(&self) -> Instant {
                let mut reads = self.reads.lock().unwrap();
                *reads += 1;
                let passed = if *reads > self.at { 11 } else { 0 };
                self.start + Duration::from_secs(passed)
            }
            fn sleep_until(&self, end: Instant) -> straumr_http::Sleep {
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
            let mut c =
                ProxyConnector::new(Resolver::routes(routes)).with_timeout(Duration::from_secs(10));
            c.clock = Some(Arc::new(Jump {
                start: crate::testing::monotonic_now(),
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
            assert!(!untried || !c.shared.down.holds(&proxy), "{at}");
            untried
        });
        assert!(untried, "the time never ended between the two addresses");
    }
}
