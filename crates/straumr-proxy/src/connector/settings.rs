//! How a connector is made, and what it is set to.
use super::{ProxyConnector, memory::ConnectorMemory};
use crate::auth::LoginProvider;
use crate::error::ConnectError;
use crate::handshake::Limits;
use crate::network::{Network, SystemNetwork};
use crate::resolver::Resolver;
use crate::target::Target;
use std::{fmt, sync::Arc};
use straumr_base::time::Clock;
use straumr_dial::TlsPolicy;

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

/// Record which opaque policies were supplied without asking application
/// code to describe itself, even through Debug.
#[derive(Clone, Default, Debug)]
pub(super) struct Overrides {
    network: bool,
    entropy: bool,
    proxy_tls: bool,
    origin_tls: bool,
}
impl fmt::Debug for ProxyConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConnector")
            .field("resolver", &self.config.resolver)
            .field("timeout", &self.config.timeout)
            .field("standalone_keepalive", &self.config.keepalive)
            .field("limits", &self.config.limits)
            .field("down_ttl", &self.config.down_ttl)
            .field("socks_addresses", &self.config.socks_addresses)
            .field("login_backoff", &self.config.login_backoff)
            .field("login_provider", &self.config.provider.is_some())
            .field("observer", &self.config.observer.is_some())
            .field("custom_clock", &self.config.clock.is_some())
            .field("overrides", &self.config.overrides)
            .finish_non_exhaustive()
    }
}

impl ProxyConnector {
    /// Snapshot of the budgets used by this connector.
    pub fn settings(&self) -> ConnectorSettings {
        ConnectorSettings {
            timeout: self.config.timeout,
            keepalive: self.config.keepalive,
            limits: self.config.limits,
            down_ttl: self.config.down_ttl,
            socks_addresses: self.config.socks_addresses.get(),
            login_backoff: self.config.login_backoff,
        }
    }

    /// One with a memory of its own. Make it once, and hand out clones: see
    /// [`ProxyConnector`]. On the clock that the resolver was given, if any.
    pub fn new(resolver: Resolver) -> Self {
        let lists = resolver.clock().clone();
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
    pub fn new_with_clock(resolver: Resolver, clock: straumr_base::Shared<dyn Clock>) -> Self {
        Self::on(resolver, clock.clone(), Some(clock))
    }

    fn on(
        resolver: Resolver,
        lists: straumr_base::Shared<dyn Clock>,
        clock: Option<straumr_base::Shared<dyn Clock>>,
    ) -> Self {
        let memory = ConnectorMemory::new(lists, resolver.network().clone());
        Self {
            config: Arc::new(super::Config {
                clock,
                resolver,
                entropy: straumr_base::entropy::SharedEntropy::default(),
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
                login_backoff: straumr_base::time::Timeout::After(
                    crate::tuning::login::LOGIN_BACKOFF,
                ),
                proxy_tls: TlsPolicy::default(),
                origin_tls: TlsPolicy::default(),
                provider: None,
                observer: None,
                network: straumr_base::Shared::new(Arc::new(SystemNetwork)),
                memory,
                overrides: Overrides::default(),
            }),
        }
    }
    /// Make every lookup and every connection of this connector through `network`, also
    /// under an `HttpConnector`. See [`Network`] for what that
    /// covers. What is known of refused logins and of proxies that are down begins anew,
    /// since it was found out on another network. The resolver stays the same.
    ///
    /// Under [`Self::connect_blocking`] only the sockets of [`SystemNetwork`] will do.
    // shared: Take the reference into Shared on entry.
    pub fn with_network(mut self, network: Arc<dyn Network>) -> Self {
        let network = straumr_base::Shared::new(network);
        let config = Arc::make_mut(&mut self.config);
        config.overrides.network = true;
        config.network = network;
        config.memory = ConnectorMemory::new(
            config.memory.clock.clone(),
            config.resolver.network().clone(),
        );
        self
    }
    /// Supplies entropy for tunnel and forwarding Digest authentication.
    pub fn with_entropy(mut self, entropy: straumr_base::entropy::SharedEntropy) -> Self {
        let config = Arc::make_mut(&mut self.config);
        config.overrides.entropy = true;
        config.entropy = entropy;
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
        Arc::make_mut(&mut self.config).timeout = timeout;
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
        Arc::make_mut(&mut self.config).keepalive = keepalive;
        self
    }
    /// Limits for each tunnel handshake, including any reconnections.
    /// See [`Limits::new`]. Forwarded HTTP responses use the client's limits.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        Arc::make_mut(&mut self.config).limits = limits;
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
        Arc::make_mut(&mut self.config).down_ttl = ttl;
        self
    }

    /// How many addresses of an origin a `socks5` proxy is asked for, 4 by default. It is asked
    /// for the next one after a reply that it could not get to the last. If it refuses an
    /// address type, further addresses of that family are skipped and do not count.
    /// A `socks4` proxy is asked for the first IPv4 address alone, since its reply does
    /// not say why it refused.
    pub fn with_socks_addresses(mut self, addresses: std::num::NonZeroUsize) -> Self {
        Arc::make_mut(&mut self.config).socks_addresses = addresses;
        self
    }

    /// Maximum wait after attempts with a password that is not known to work and
    /// received no verdict.
    pub fn with_login_backoff(mut self, maximum: straumr_base::time::Timeout) -> Self {
        Arc::make_mut(&mut self.config).login_backoff = maximum;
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
        let config = Arc::make_mut(&mut self.config);
        config.overrides.proxy_tls = true;
        config.proxy_tls = policy;
        self
    }
    /// How the origin of an HTTPS request is authenticated.
    pub fn with_origin_tls(mut self, policy: TlsPolicy) -> Self {
        let config = Arc::make_mut(&mut self.config);
        config.overrides.origin_tls = true;
        config.origin_tls = policy;
        self
    }
    /// How the servers of PAC scripts are authenticated: [`Resolver::with_pac_tls`] for the
    /// resolver of this connector, which keeps what it knows of logins and of proxies that are
    /// down. [`Self::with_tls`] says nothing about them.
    #[cfg(feature = "pac")]
    pub fn with_pac_tls(mut self, policy: TlsPolicy) -> Self {
        Arc::make_mut(&mut self.config).resolver = self.config.resolver.with_pac_tls(policy);
        self
    }
    /// Negotiate and NTLM logins.
    // shared: Take the reference into Shared on entry.
    pub fn with_login(mut self, provider: Arc<dyn LoginProvider>) -> Self {
        let provider = straumr_base::Shared::new(provider);
        Arc::make_mut(&mut self.config).provider = Some(provider);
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
    /// [`ConnectError::others`], or by [`Tunnel::earlier`](crate::Tunnel::earlier) if the other worked. That can
    /// be a proxy that refused the login.
    pub fn on_failure(
        mut self,
        observer: impl Fn(&Target, &ConnectError) + Send + Sync + 'static,
    ) -> Self {
        Arc::make_mut(&mut self.config).observer =
            Some(straumr_base::Shared::new(Arc::new(observer)));
        self
    }
    pub fn resolver(&self) -> &Resolver {
        &self.config.resolver
    }
}
