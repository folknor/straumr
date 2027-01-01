//! Takes a target through its routes to an open stream.
use crate::auth::LoginProvider;
use crate::error::{ConnectError, ConnectFailure, TimeLimit};
use crate::handshake::Limits;
use crate::network::{Means, Network};
use crate::proxy::Proxy;
use crate::resolver::Resolver;
use crate::target::Target;
use futures_lite::future;
use std::sync::Arc;
use straumr_base::time::{Clock, Cutoff};
use straumr_dial::TlsPolicy;
use straumr_dial::socket::Driver;
use straumr_dial::{DialContext, DialOptions};

mod attempt;
mod choice;
mod destinations;
mod inspection;
mod job;
mod leg;
mod memory;
mod opening;
mod proxy_tls;
mod report;
mod route;
mod search;
mod service;
mod settings;
mod shared;
#[cfg(test)]
mod tests;
mod tunnel;
mod verdict;
mod way;

pub(crate) use attempt::RoutePlan;
#[cfg(feature = "http-connector")]
pub(crate) use choice::Forward;
pub(crate) use choice::Mode;
use memory::ConnectorMemory;
use report::SelectionFailure;
#[cfg(feature = "http-connector")]
pub(crate) use service::Opened;
pub use settings::ConnectorSettings;
use settings::Overrides;
pub use tunnel::{BlockingTunnel, Tunnel};
#[cfg(feature = "http-connector")]
pub(crate) use way::Way;

type Observer = dyn Fn(&Target, &ConnectError) + Send + Sync;
type Connected<T> = std::result::Result<T, ConnectError>;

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
    // Route jobs may be polled by another caller. Each owns one snapshot.
    pub(crate) config: Arc<Config>,
}

#[derive(Clone)]
pub(crate) struct Config {
    pub(crate) entropy: straumr_base::entropy::SharedEntropy,
    /// Of the connections opened here. An HTTP client brings its own.
    clock: Option<straumr_base::Shared<dyn Clock>>,
    resolver: Resolver,
    timeout: straumr_base::time::Timeout,
    keepalive: straumr_base::time::Timeout,
    limits: Limits,
    down_ttl: straumr_base::time::Timeout,
    socks_addresses: std::num::NonZeroUsize,
    login_backoff: straumr_base::time::Timeout,
    proxy_tls: TlsPolicy,
    pub(crate) origin_tls: TlsPolicy,
    provider: Option<straumr_base::Shared<dyn LoginProvider>>,
    observer: Option<straumr_base::Shared<Observer>>,
    network: straumr_base::Shared<dyn Network>,
    memory: Arc<ConnectorMemory>,
    overrides: Overrides,
}

impl ProxyConnector {
    /// Allow refused credentials to be sent again, after the user has dealt
    /// with the problem. Attempts holding old entries cannot undo this. That a proxy
    /// asked for Digest is forgotten with them, so that Basic can go out again.
    ///
    /// This is for every clone, and with [`Self::shared`] for the whole process.
    pub fn clear_refusals(&self) {
        self.config.memory.logins.clear();
    }
    /// How many logins are blocked by refusal or exhausted Digest renewal.
    /// A live count across clones. Active or delayed logins can also pin slots.
    pub fn refusal_count(&self) -> usize {
        self.config.memory.logins.refusal_count()
    }
    /// Forget only this blocked address and credential pair across all clones.
    /// This permits Basic again. Attempts holding the old entry keep it.
    pub fn clear_refusal(&self, proxy: &Proxy) -> bool {
        self.config.memory.logins.clear_refusal(proxy)
    }

    /// Open a stream to the target on async-io sockets. It works under any
    /// executor. TLS to the origin is up to the caller.
    pub async fn connect(&self, target: &Target) -> std::result::Result<Tunnel, ConnectError> {
        self.tunnel(target, Driver::Blocking, crate::network::StreamKind::Duplex)
            .await
    }
    /// The same on sockets of the tokio runtime this is called in.
    #[cfg(feature = "tokio")]
    pub async fn connect_tokio(
        &self,
        target: &Target,
    ) -> std::result::Result<Tunnel, ConnectError> {
        self.tunnel(target, Driver::Tokio, crate::network::StreamKind::Duplex)
            .await
    }
    async fn tunnel(
        &self,
        target: &Target,
        driver: Driver,
        stream_kind: crate::network::StreamKind,
    ) -> Connected<Tunnel> {
        let clock = match self
            .config
            .clock
            .clone()
            .map_or_else(|| driver.try_clock(), Ok)
        {
            Ok(clock) => clock,
            Err(error) => {
                return self.report(
                    target,
                    Err(ConnectError::before(ConnectFailure::Clock(error))),
                );
            }
        };
        let plan = RoutePlan {
            end: Cutoff::after(clock, self.config.timeout),
            limit: TimeLimit::Connector,
            mode: Mode::Tunnel,
        };
        let means = Means {
            driver,
            context: DialContext::new(DialOptions {
                keepalive: self.config.keepalive,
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
        let own = self
            .config
            .clock
            .as_deref()
            .map(crate::work::check_blocking);
        if let Err(error) = self
            .config
            .resolver
            .check_blocking()
            .and(own.unwrap_or(Ok(())))
        {
            let error = SelectionFailure::Lookup(error).report(None);
            return self.report(target, Err(error));
        }
        // A losing route may own the next lookup permit or root load. Let the
        // search drop every such claim before a synchronous logger can join it.
        let tunnel = straumr_diagnostics::told_after(|| {
            future::block_on(self.tunnel(
                target,
                Driver::Blocking,
                crate::network::StreamKind::BlockingSocket,
            ))
        })?;
        let way = tunnel.way.clone();
        let blocking = tunnel.into_blocking();
        self.report(target, way.blocking(blocking))
    }

    /// Tells the observer of a failure.
    pub(crate) fn report<T>(&self, target: &Target, result: Connected<T>) -> Connected<T> {
        if let (Err(e), Some(observer)) = (&result, &self.config.observer) {
            observer(target, e);
        }
        result
    }
}

impl From<crate::error::ConnectError> for crate::auth::LoginError {
    fn from(error: crate::error::ConnectError) -> Self {
        Self::other(error)
    }
}
impl From<crate::error::RouteError> for crate::auth::LoginError {
    fn from(error: crate::error::RouteError) -> Self {
        Self::other(error)
    }
}
