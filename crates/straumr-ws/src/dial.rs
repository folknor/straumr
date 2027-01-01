//! Opening connections from a URL (feature `dial`). Sockets, TLS and proxies
//! are those of `straumr-dial`; this adds the deadline and the upgrade.

use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use straumr_base::time::Timeout;

use futures_lite::{AsyncRead, AsyncWrite, future};
use straumr_base::time::{Clock, Cutoff};
use straumr_dial::{
    ConnectError, Connector, ConnectorStage, DialContext, DialOptions, Direct, Driver, Duplex,
    HttpProtocol, Resolver, Target, TlsPeer, TlsPolicy, TunnelParts,
    socket::DnsPool,
    straumr_tls::tls::{Error as TlsError, HandshakeInfo},
};
use straumr_host::stream::poll_stream;

use crate::driver::opening;
use crate::opening::client::{ClientOpening, Refusal, ResponseRejected};
use crate::opening::{ConfigError, UrlError, WsUrl};

/// How connections are opened: the route, the TLS trust, and the deadline.
/// Keep one for many connections; clones share the loaded trust roots.
///
/// Pass it to [`blocking::dial`](crate::blocking::dial) or, with the `tokio`
/// feature, `tokio::dial`. By default a connection goes straight to the
/// server and trusts the root sets compiled into straumr-tls across the
/// dependency graph. With neither `webpki-roots` nor `native-roots`, `wss`
/// fails with [`DialError::TlsSetup`] before dialling unless
/// [`with_connector`](Self::with_connector) selects a connector with its own TLS policy.
///
/// # Examples
///
/// ```no_run
/// use std::time::Duration;
/// use straumr_ws::{ClientHandshake, Dialer, blocking};
///
/// let dialer = Dialer::new().with_timeout(Duration::from_secs(10).into());
/// let request = ClientHandshake::template()
///     .with_protocols(&["jmap"])?
///     .with_header("authorization", b"Bearer t0k3n")?;
/// let (mut ws, protocol) = blocking::dial("wss://mail.example/ws", &request, &dialer)?;
/// assert_eq!(protocol.as_deref(), Some("jmap"));
/// ws.send_text("{}")?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct Dialer {
    route: Route,
    clock: Option<straumr_base::Shared<dyn Clock>>,
    entropy: straumr_base::entropy::SharedEntropy,
    timeout: Timeout,
    options: DialOptions,
    address: Option<SocketAddr>,
}

#[derive(Clone)]
enum Route {
    Direct(Box<Direct>),
    Custom(straumr_base::Shared<dyn Connector>),
}

impl Route {
    fn connector(&self) -> &dyn Connector {
        match self {
            Self::Direct(direct) => direct.as_ref(),
            Self::Custom(connector) => connector.as_ref(),
        }
    }
}

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialer")
            .field("timeout", &self.timeout)
            .field("tcp_keepalive", &self.options.keepalive)
            .field("address_override", &self.address.is_some())
            .field("attempt_delay", &self.options.attempt_delay)
            .field("custom_connector", &matches!(self.route, Route::Custom(_)))
            .finish_non_exhaustive()
    }
}

impl Default for Dialer {
    fn default() -> Self {
        Self::new()
    }
}

impl Dialer {
    /// Default budget for the full WebSocket opening handshake.
    pub const DEFAULT_TIMEOUT: Duration = crate::tuning::DIAL_TIMEOUT;

    /// A direct route, 30 seconds to be ready, TCP keepalive after 60.
    ///
    /// # Examples
    ///
    /// See [`Dialer`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            route: Route::Direct(Box::default()),
            clock: None,
            entropy: straumr_base::entropy::SharedEntropy::default(),
            timeout: Timeout::After(Self::DEFAULT_TIMEOUT),
            options: DialOptions::default(),
            address: None,
        }
    }

    /// The clock of a connection for as long as it lives, in both drivers: for
    /// opening it, for its [`Keepalive`](crate::Keepalive), and for the
    /// timeouts of the [blocking stream](crate::blocking::Blocking). A connector
    /// gets it with the deadline, and judges its own limits for the connection
    /// on it too.
    ///
    /// Without one it is the operating system's clock for the blocking driver
    /// and that of the runtime for the tokio one.
    ///
    /// The clock has to wake without the thread that waits for it, or a
    /// blocking timeout never comes. The Tokio driver calls it and polls and drops
    /// its sleeps without driver locks. None of that may block. The clock must release its own locks before it
    /// wakes a task, which may read the clock at once.
    #[must_use]
    pub fn with_clock(mut self, clock: straumr_base::Shared<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Draws the opening nonce and the connection's masking keys from `source` instead of
    /// the system's [`straumr_base::entropy::OsRng`]. TLS has a source of its own:
    /// [`TlsPolicy::with_entropy`].
    #[must_use]
    pub fn with_entropy(mut self, source: straumr_base::entropy::SharedEntropy) -> Self {
        self.entropy = source;
        self
    }

    /// The time for everything from the name lookup to the verified `101`,
    /// proxies and TLS included. A connector may have a shorter limit of its
    /// own: `ProxyConnector` does. [`straumr_base::time::Timeout::Off`] turns it off.
    ///
    /// # Examples
    ///
    /// See [`Dialer`].
    #[must_use]
    pub fn with_timeout(mut self, timeout: Timeout) -> Self {
        self.timeout = timeout;
        self
    }

    /// Validate the configured connector before dialing any target. A dialer
    /// used only for cleartext can skip this even with unusable TLS settings.
    /// A TLS factory is not run: there is no server name to run it for yet.
    ///
    /// # Errors
    ///
    /// Returns the connector's configuration error, including TLS setup failures.
    pub fn check(&self) -> Result<(), DialError> {
        self.route.connector().check().map_err(DialError::from)
    }

    /// Configure a direct route and require usable static TLS settings at
    /// startup. A per-host factory is checked for conflicting settings and
    /// runs only on a TLS request. Cleartext URLs remain usable.
    pub fn with_direct_tls(mut self, policy: TlsPolicy) -> Result<Self, DialError> {
        policy
            .check_required()
            .map_err(|e| DialError::TlsSetup(ConnectError::setup(e)))?;
        self.route = Route::Direct(Box::new(Direct(policy)));
        Ok(self)
    }

    /// Opens streams through `connector`, such as the `HttpConnector` of
    /// `straumr-proxy`, which finds the proxy and tunnels through it. TLS is
    /// the connector's then, and so is the trust. For a direct route with
    /// custom trust, pass `Arc::new(Direct(policy))`.
    ///
    /// The connector is asked for an `http` or `https` URL in place of `ws`
    /// or `wss`, and for a tunnel
    /// ([`RouteRequirement::Tunnel`](straumr_dial::RouteRequirement::Tunnel)).
    ///
    /// Make a connector once, and give clones of its `Arc` to every dialer and every
    /// reconnect. That of `straumr-proxy` remembers which logins a proxy has refused and
    /// which proxies are down. One made anew for each attempt knows neither: it can send a
    /// refused password again and again, until the account is locked.
    /// `HttpConnector::shared_system` there (feature `system-trust`) makes one that goes by the
    /// proxy settings and the trust of this machine.
    ///
    /// A stream that the connector has handed over can still be given up, for instance because
    /// the server refuses the upgrade or the time runs out. If it works and nothing of the
    /// request is stuck in it, its `poll_close` is then called once, so that TLS can say
    /// `close_notify`. Nobody waits for that or calls it again. If the future of `tokio::dial` is
    /// dropped, the call comes from that drop, which can be on another thread and outside of any
    /// runtime.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use straumr_ws::straumr_dial::Direct;
    /// use straumr_ws::Dialer;
    ///
    /// let dialer = Dialer::new().with_connector(Arc::new(Direct::default()));
    /// # let _ = dialer;
    /// ```
    #[must_use]
    // shared: Take the reference into Shared on entry.
    pub fn with_connector(mut self, connector: Arc<dyn Connector>) -> Self {
        self.route = Route::Custom(straumr_base::Shared::new(connector));
        self
    }

    /// Idle time before TCP probes the peer. Not the WebSocket
    /// [`Keepalive`](crate::Keepalive), which the handshake carries.
    /// [`straumr_base::time::Timeout::Off`] leaves the setting of the system as it is. Any other time is
    /// rounded and capped as in [`DialOptions::keepalive`](straumr_dial::DialOptions::keepalive).
    ///
    /// # Examples
    ///
    /// ```
    /// let dialer = straumr_ws::Dialer::new().with_tcp_keepalive(straumr_base::time::Timeout::Off);
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_tcp_keepalive(mut self, idle: Timeout) -> Self {
        self.options.keepalive = idle;
        self
    }

    /// Looks names up in place of the system: that of the server on a direct
    /// connection, and that of a proxy. The name of a server behind a proxy goes
    /// to the proxy, unless that takes addresses only. A connector of the
    /// application's own gets the resolver with the target, as it does the two
    /// settings below.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{net::SocketAddr, sync::Arc};
    /// use straumr_ws::straumr_dial::{Resolve, Resolver};
    ///
    /// struct Fixed(SocketAddr);
    /// impl Resolver for Fixed {
    ///     fn resolve(&self, _host: &str, port: u16) -> Resolve {
    ///         let address = SocketAddr::new(self.0.ip(), port);
    ///         Box::pin(async move { Ok(vec![address]) })
    ///     }
    /// }
    ///
    /// let known = Fixed(([192, 0, 2, 1], 0).into());
    /// let dialer = straumr_ws::Dialer::new().with_resolver(Arc::new(known));
    /// # let _ = dialer;
    /// ```
    #[must_use]
    // shared: Take the reference into Shared on entry.
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
        self.options.resolver = Some(straumr_base::Shared::new(resolver));
        self
    }

    /// Whose permits a lookup by the system takes. By default they are the 16
    /// that everything here shares.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroUsize;
    /// use straumr_ws::straumr_dial::socket::DnsPool;
    ///
    /// let own = DnsPool::new(NonZeroUsize::MIN);
    /// let dialer = straumr_ws::Dialer::new().with_dns_pool(own);
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_dns_pool(mut self, pool: DnsPool) -> Self {
        self.options.dns = pool;
        self
    }

    /// Time between the starts of two attempts at different addresses, 250 ms
    /// by default. [`straumr_base::time::Timeout::Off`] waits for one to fail before the next.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// let dialer = straumr_ws::Dialer::new().with_attempt_delay(straumr_ws::Timeout::After(Duration::from_millis(100)));
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_attempt_delay(mut self, delay: Timeout) -> Self {
        self.options.attempt_delay = delay;
        self
    }

    /// Connects to `address` without looking the host up. The certificate and
    /// the `Host` are still those of the URL.
    ///
    /// # Examples
    ///
    /// ```
    /// let dialer = straumr_ws::Dialer::new().with_address(([127, 0, 0, 1], 9222).into());
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_address(mut self, address: SocketAddr) -> Self {
        self.address = Some(address);
        self
    }
}

mod error;
use error::upgrade_error;
pub use error::{DialError, DialFailure, Stage, UpgradeIo};
mod attempt;

struct Opening {
    target: Target,
    client: ClientOpening,
}

mod guard;
use guard::DialIo;

/// What a dial has come to. Each driver has a public type of its own over it, since a stream of a
/// Tokio runtime is of no use to a thread that blocks.
///
/// During the opening, the shared driver validates counts and tells [`DialIo`]
/// about a violation before drop. After the upgrade these calls check what the stream says, and make
/// its timeouts final: `into_inner` of a WebSocket gives the public types away.
struct Connected {
    io: Box<dyn Duplex>,
    tls_peer: Option<TlsPeer>,
    handshake: Option<HandshakeInfo>,
}
impl Connected {
    fn read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        let read = read.map(|read| straumr_base::Transfer::Read.count(buf.len(), read));
        poll_stream(read, cx)
    }
    fn write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.io).poll_write(cx, buf);
        let written = written.map(|n| straumr_base::Transfer::Write.count(buf.len(), n));
        poll_stream(written, cx)
    }
    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_stream(Pin::new(&mut self.io).poll_flush(cx), cx)
    }
    fn close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_stream(Pin::new(&mut self.io).poll_close(cx), cx)
    }
}
struct Opened {
    stream: Connected,
    /// The one it was opened on.
    #[cfg(feature = "tokio")]
    clock: straumr_base::Shared<dyn Clock>,
    driver: crate::driver::Session,
    protocol: Option<crate::opening::Subprotocol>,
}

pub(crate) mod blocking;

#[cfg(feature = "tokio")]
pub(crate) mod tokio;

#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "tokio"))]
use tests::Says;

/// The URL that a connector is asked for. This is a second parser, and it stays one.
///
/// A connector needs more than the host and the port: a PAC script is shown the path of a plain
/// `ws` URL, normalized as in a browser, while the request carries it as it was given. And every
/// connector, the direct one too, gets a host that the URL standard admits. [`WsUrl`] cannot judge
/// that itself, since the crate has no IDNA tables without `dial`.
fn connector_origin(url: &WsUrl) -> Result<straumr_dial::OriginHost, crate::opening::UrlError> {
    straumr_dial::OriginHost::from_parts(url.transport().into(), url.web_authority(), url.target())
        .map_err(|_| crate::opening::UrlError::Connector)
}
