//! Opening connections from a URL (feature `dial`). Sockets, TLS and proxies
//! are those of `straumr-http`; this adds the deadline and the upgrade.

use std::{
    fmt,
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use futures_lite::{AsyncRead, AsyncWrite, future};
use straumr_crypto::rng::{EntropySource, OsRng};
use straumr_http::{
    ConnectStage, Connector, DialContext, DialOptions, Direct, Driver, Duplex, Error as HttpError,
    ErrorKind, InvalidRequest, LocalKind, Protocol, Resolver, Target, TlsPeer, TransportParts,
    TransportRoute,
    socket::DnsPool,
    straumr_tls::tls::{Error as TlsError, HandshakeInfo},
};
use straumr_time::{Clock, Cutoff, over, poll_stream};

use crate::{
    ClientOpening, Refusal,
    conn::Connection,
    driver::opening::{self, OpeningIo},
    error::{ConfigError, ResponseRejected, UrlError},
    url::WsUrl,
};

/// Failure of one dial, correlated with connector and WebSocket events.
#[derive(Debug)]
pub struct DialFailure {
    /// Absent when the runtime or destination failed validation before context creation.
    pub connection: Option<straumr_diagnostics::ConnectionId>,
    /// The operation that failed and its original error.
    pub reason: DialError,
}
impl fmt::Display for DialFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.connection {
            Some(id) => write!(f, "WebSocket dial {} failed", id.get()),
            None => f.write_str("WebSocket dial failed before connection setup"),
        }
    }
}
impl std::error::Error for DialFailure
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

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
/// let dialer = Dialer::new().with_timeout(Duration::from_secs(10));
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
    clock: Option<Arc<dyn Clock>>,
    entropy: Arc<dyn EntropySource>,
    timeout: Duration,
    options: DialOptions,
    address: Option<SocketAddr>,
}

#[derive(Clone)]
enum Route {
    Direct(Box<Direct>),
    Custom(Arc<dyn Connector>),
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

#[test]
fn dialer_debug_hides_override() {
    let dialer = Dialer::new()
        .with_address(([192, 0, 2, 7], 29741).into())
        .with_connector(Arc::new(Direct::default()));
    let direct = dialer
        .clone()
        .with_direct_tls(crate::TlsPolicy::default())
        .unwrap();
    assert!(format!("{direct:?}").contains("custom_connector: false"));
    let text = format!("{dialer:?} {dialer:#?}");
    assert!(text.contains("custom_connector: true") && text.contains("attempt_delay"));
    assert!(!text.contains("192.0.2.7") && !text.contains("29741"));
}

#[test]
fn upgrade_io_names_the_failed_operation() {
    let error = HttpError::with_source(ErrorKind::Transport, std::io::Error::other("peer"));
    let failure = DialError::Io(crate::IoOperation::Read, error);
    assert_eq!(failure.to_string(), "reading the WebSocket stream failed");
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
            // budget: fixed
            route: Route::Direct(Box::default()),
            clock: None,
            // budget: fixed
            entropy: Arc::new(OsRng),
            timeout: Self::DEFAULT_TIMEOUT,
            options: DialOptions::default(),
            address: None,
        }
    }

    /// The clock of a connection for as long as it lives, in both drivers: for
    /// opening it, for its [`Keepalive`](crate::Keepalive), and for the
    /// timeouts of [`blocking::Stream`](crate::blocking::Stream). A connector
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
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Draws the opening nonce and the connection's masking keys from `source` instead of
    /// the system's [`OsRng`]. TLS has a source of its own:
    /// [`TlsPolicy::with_entropy`](crate::TlsPolicy::with_entropy).
    #[must_use]
    pub fn with_entropy(mut self, source: Arc<dyn EntropySource>) -> Self {
        self.entropy = source;
        self
    }

    /// The time for everything from the name lookup to the verified `101`,
    /// proxies and TLS included. A connector may have a shorter limit of its
    /// own: `ProxyConnector` does. [`Duration::MAX`] turns it off.
    ///
    /// # Examples
    ///
    /// See [`Dialer`].
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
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
    pub fn with_direct_tls(mut self, policy: crate::TlsPolicy) -> Result<Self, DialError> {
        policy
            .check_required()
            .map_err(|e| DialError::TlsSetup(HttpError::with_source(ErrorKind::TlsSetup, e)))?;
        // budget: fixed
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
    /// ([`RouteRequirement::Tunnel`](straumr_http::RouteRequirement::Tunnel)).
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
    /// use straumr_ws::{Dialer, Direct};
    ///
    /// let dialer = Dialer::new().with_connector(Arc::new(Direct::default()));
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_connector(mut self, connector: Arc<dyn Connector>) -> Self {
        self.route = Route::Custom(connector);
        self
    }

    /// Idle time before TCP probes the peer. Not the WebSocket
    /// [`Keepalive`](crate::Keepalive), which the handshake carries.
    /// [`Duration::MAX`] leaves the setting of the system as it is. Any other time is
    /// rounded and capped as in [`DialOptions::keepalive`](straumr_http::DialOptions::keepalive).
    ///
    /// # Examples
    ///
    /// ```
    /// let dialer = straumr_ws::Dialer::new().with_tcp_keepalive(std::time::Duration::MAX);
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_tcp_keepalive(mut self, idle: Duration) -> Self {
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
    /// use straumr_http::{Resolve, Resolver};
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
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
        self.options.resolver = Some(resolver);
        self
    }

    /// Whose permits a lookup by the system takes. By default they are the 16
    /// that everything here shares.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroUsize;
    /// use straumr_http::socket::DnsPool;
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
    /// by default. [`Duration::MAX`] waits for one to fail before the next.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// let dialer = straumr_ws::Dialer::new().with_attempt_delay(Duration::from_millis(100));
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_attempt_delay(mut self, delay: Duration) -> Self {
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

    fn prepare(
        &self,
        url: &str,
        handshake: &crate::ClientOptions,
        driver: Driver,
    ) -> Result<Opening, DialFailure> {
        let clock = self
            .clock
            .clone()
            .or_else(|| driver.try_clock())
            .ok_or_else(|| DialFailure {
                connection: None,
                reason: DialError::Connector(HttpError::with_source(
                    ErrorKind::Invalid,
                    InvalidRequest::Runtime,
                )),
            })?;
        let deadline = Cutoff::after(clock, self.timeout);
        // All that can be wrong with the request, before anything is dialled.
        let url = WsUrl::parse(url).map_err(|e| DialFailure {
            connection: None,
            reason: DialError::Url(e),
        })?;
        let origin = connector_origin(&url).map_err(|e| DialFailure {
            connection: None,
            reason: DialError::Url(e),
        })?;
        let source = Arc::clone(&self.entropy);
        // One number for the connection and for the WebSocket on it.
        let context = DialContext::new(self.options.clone());
        let client = ClientOpening::numbered(
            handshake,
            url.destination(),
            source,
            context.connection().id,
        )
        .map_err(|e| DialFailure {
            connection: Some(context.connection().id),
            reason: match e {
                crate::client::Preparation::Config(e) => DialError::Config(e),
                crate::client::Preparation::Setup(e) => DialError::ConnectionSetup(e),
            },
        })?;
        let target = Target {
            origin,
            address: self.address,
            preferred_protocol: Protocol::Http1,
            context,
            driver,
            deadline,
            requirement: straumr_http::RouteRequirement::Tunnel,
        };
        Ok(Opening { target, client })
    }

    fn open_blocking(
        &self,
        url: &str,
        handshake: &crate::ClientOptions,
    ) -> Result<Opened, DialFailure> {
        let opening = self.prepare(url, handshake, Driver::Blocking)?;
        future::block_on(self.attempt(opening))
    }

    #[cfg(feature = "tokio")]
    async fn open(
        &self,
        url: &str,
        handshake: &crate::ClientOptions,
    ) -> Result<Opened, DialFailure> {
        let opening = self.prepare(url, handshake, Driver::Tokio)?;
        let mut work = std::pin::pin!(self.attempt(opening));
        // Declared after the work, so that it is dropped before it.
        let relay = Relay::default();
        poll_fn(|cx| relay.poll(cx, work.as_mut())).await
    }

    async fn attempt(&self, opening: Opening) -> Result<Opened, DialFailure> {
        let connection = Some(opening.target.context.connection().id);
        self.establish(opening)
            .await
            .map_err(|reason| DialFailure { connection, reason })
    }

    async fn establish(&self, opening: Opening) -> Result<Opened, DialError> {
        let Opening { target, client } = opening;
        let connection = target.context.connection().id;
        let deadline = target.deadline.clone();
        let TransportParts {
            // Declared before the stream, so that it is dropped after it. The route can hold the
            // turn to try a password at a proxy, and nothing may go out once another has that.
            route,
            io,
            tls_peer,
            origin_handshake: handshake,
            ..
        } = target.connect(self.route.connector()).await?.into_parts();
        let mut io = DialIo::new(io, deadline.clone(), connection);
        if !matches!(route, TransportRoute::Origin(Protocol::Http1)) {
            return Err(DialError::Connector(HttpError::with_source(
                ErrorKind::Invalid,
                InvalidRequest::Route,
            )));
        }
        let upgrade = async {
            opening::drive_client(&mut io, client)
                .await
                .map_err(|error| upgrade_error(tls_peer, error))
        };
        let late = DialError::UpgradeTimeout;
        let (connection, protocol) = deadline.race(upgrade, late).await?;
        Ok(Opened {
            stream: Connected {
                io: io.into_inner(),
                tls_peer,
                handshake,
            },
            clock: Arc::clone(deadline.clock()),
            connection,
            protocol,
        })
    }
}

/// By what happened, which has the same name through a proxy. The stage only says
/// where a timeout was.
impl From<HttpError> for DialError {
    fn from(error: HttpError) -> Self {
        match error.kind() {
            ErrorKind::ConnectTimeout => Self::ConnectorTimeout(error),
            ErrorKind::OriginCertificate => Self::Certificate(error),
            ErrorKind::OriginTls => Self::Tls(error),
            ErrorKind::TlsSetup => Self::TlsSetup(error),
            ErrorKind::Connect | ErrorKind::Local(LocalKind::Socket) => Self::Connect(error),
            _ => Self::Connector(error),
        }
    }
}

struct Opening {
    target: Target,
    client: ClientOpening,
}

mod guard;
use guard::DialIo;
#[cfg(feature = "tokio")]
use tokio::Relay;

/// Reject impossible counts before recording a successful poll or advancing
/// a caller's buffer. The connector supplies the stream in all three adapters.
fn checked_count(
    transfer: straumr_base::Transfer,
    result: Poll<io::Result<usize>>,
    offered: usize,
) -> Poll<io::Result<usize>> {
    match result {
        Poll::Ready(Ok(n)) if transfer.check(offered, n).is_err() => {
            Poll::Ready(Err(io::ErrorKind::InvalidData.into()))
        }
        other => other,
    }
}

/// A server checks our side of a TLS 1.3 handshake only after we are done with it.
/// So what it says then is a failure of TLS too, unlike an end of the stream.
fn upgrade_error(peer: Option<TlsPeer>, error: crate::client::AnswerError) -> DialError {
    use crate::client::AnswerError;
    match error {
        AnswerError::Io(operation, e) => {
            let error = HttpError::from_stream(peer, e);
            match error.kind() {
                ErrorKind::Truncated | ErrorKind::Transport => DialError::Io(operation, error),
                _ => error.into(),
            }
        }
        AnswerError::Refused(r) => DialError::Refused(r),
        AnswerError::Response(e) => DialError::Response(e),
        AnswerError::Expired => DialError::UpgradeTimeout,
    }
}

struct Connected {
    io: Box<dyn Duplex>,
    tls_peer: Option<TlsPeer>,
    handshake: Option<HandshakeInfo>,
}
struct Opened {
    stream: Connected,
    /// The one it was opened on.
    clock: Arc<dyn Clock>,
    connection: Connection,
    protocol: Option<crate::SelectedProtocol>,
}

/// The operation that timed out. A connector may omit its stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The original stage, including pool waits and future HTTP stages.
    Transport(Option<ConnectStage>),
    /// The WebSocket request and its response.
    Upgrade,
}

/// Why no connection was opened. No message quotes the URL or a header.
///
/// # Examples
///
/// ```
/// use straumr_ws::{ClientHandshake, DialError, Dialer, UrlError, blocking};
///
/// match blocking::dial("http://a.example/", &ClientHandshake::template(), &Dialer::new()).map_err(|e|e.reason) {
///     Err(DialError::Url(e)) => assert_eq!(e, UrlError::InvalidScheme),
///     Err(DialError::Refused(r)) if r.status() == 401 => println!("log in again"),
///     Err(DialError::Certificate(_)) => println!("not trusted"),
///     Err(e) if e.timeout_stage().is_some() => println!("too slow"),
///     other => println!("{other:?}"),
/// }
/// ```
///
/// `Debug` quotes no foreign error, see [`crate::Error`].
#[non_exhaustive]
pub enum DialError {
    /// The URL cannot be used. Nothing was dialled.
    Url(UrlError),
    /// The request cannot be sent. Nothing was dialled.
    Config(ConfigError),
    /// The WebSocket connection could not be initialized.
    ConnectionSetup(crate::WsError),
    /// The name lookup or the connection failed, that of a proxy included. The kind
    /// of the error is `Local` if it failed on this host.
    Connect(HttpError),
    /// The server certificate could not be authenticated.
    Certificate(HttpError),
    /// TLS with the server failed for another reason. It can have refused the
    /// certificate of this client, which it may say only after the handshake.
    Tls(HttpError),
    /// The TLS policy for the server or a proxy cannot be used, for example
    /// because its roots do not load. The dial it was for was not made.
    TlsSetup(HttpError),
    /// The connector failed, in its own words. `ProxyConnector::on_failure`
    /// hears more than fits here.
    Connector(straumr_http::Error),
    /// The server answered with something other than `101`. Redirects are not
    /// followed.
    Refused(Refusal),
    /// The server's answer is not HTTP/1.1, or a `101` that breaks the rules, or its head is larger than
    /// [`crate::ClientHandshake::max_response_head`] or has too many fields.
    Response(ResponseRejected),
    /// The stream broke during the upgrade, or ended.
    Io(crate::IoOperation, HttpError),
    /// The deadline passed during the HTTP upgrade.
    UpgradeTimeout,
    /// The connector timed out before handing over the stream.
    ConnectorTimeout(HttpError),
}

impl DialError {
    /// The stage supplied by the connector or the subsequent WebSocket upgrade.
    #[must_use]
    pub fn timeout_stage(&self) -> Option<Stage> {
        match self {
            Self::UpgradeTimeout => Some(Stage::Upgrade),
            Self::ConnectorTimeout(error) => Some(Stage::Transport(error.connect_stage())),
            _ => None,
        }
    }

    /// The TLS error behind this one, and whether it is of the TLS with the
    /// server or with a proxy, if that is known.
    #[must_use]
    pub fn tls(&self) -> Option<(TlsPeer, &TlsError)> {
        self.http()?.tls()
    }

    fn http(&self) -> Option<&HttpError> {
        match self {
            Self::Connect(e)
            | Self::Certificate(e)
            | Self::Tls(e)
            | Self::TlsSetup(e)
            | Self::Connector(e)
            | Self::Io(_, e) => Some(e),
            Self::ConnectorTimeout(error) => Some(error),
            _ => None,
        }
    }
}

impl fmt::Debug for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, field): (_, &dyn fmt::Debug) = match self {
            Self::Url(e) => ("Url", e),
            Self::Config(e) => ("Config", e),
            Self::ConnectionSetup(e) => ("ConnectionSetup", e),
            Self::Connect(e) => ("Connect", e),
            Self::Certificate(e) => ("Certificate", e),
            Self::Tls(e) => ("Tls", e),
            Self::TlsSetup(e) => ("TlsSetup", e),
            Self::Connector(e) => ("Connector", e),
            Self::Refused(e) => ("Refused", e),
            Self::Response(e) => ("Response", e),
            Self::Io(_, e) => ("Io", e),
            Self::UpgradeTimeout => return f.write_str("UpgradeTimeout"),
            Self::ConnectorTimeout(error) => ("ConnectorTimeout", error),
        };
        f.debug_tuple(name).field(field).finish()
    }
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url(_) => f.write_str("the URL cannot be used"),
            Self::Config(_) => f.write_str("the request cannot be sent"),
            Self::ConnectionSetup(_) => f.write_str("the WebSocket could not be set up"),
            Self::Connect(_) => f.write_str("the server could not be reached"),
            Self::Certificate(_) => f.write_str("the server is not trusted"),
            Self::Tls(_) => f.write_str("TLS with the server failed"),
            Self::TlsSetup(_) => f.write_str("no TLS session could be prepared"),
            Self::Connector(_) => f.write_str("the connector failed"),
            Self::Refused(r) => core::fmt::Display::fmt(r, f),
            Self::Response(e) => f.write_str(crate::error::unverified(e)),
            Self::Io(operation, _) => f.write_str(operation.failure()),
            Self::UpgradeTimeout => f.write_str("timed out waiting for the upgrade"),
            Self::ConnectorTimeout(error) => f.write_str(match error.connect_stage() {
                Some(ConnectStage::Resolve) => "timed out looking up the host",
                Some(ConnectStage::Dial) => "timed out connecting",
                Some(ConnectStage::Tls) => "timed out setting up TLS",
                Some(ConnectStage::Pool) => "timed out waiting for the pool",
                _ => "timed out in the connector",
            }),
        }
    }
}

impl std::error::Error for DialError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Url(e) => Some(e),
            Self::Config(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Connect(e)
            | Self::Io(_, e)
            | Self::Tls(e)
            | Self::TlsSetup(e)
            | Self::Certificate(e)
            | Self::Connector(e) => Some(e),
            Self::ConnectionSetup(e) => Some(e),
            Self::UpgradeTimeout => None,
            Self::ConnectorTimeout(error) => Some(error),
            Self::Refused(_) => None,
        }
    }
}

#[cfg(test)]
struct Says(Option<io::ErrorKind>);
#[cfg(test)]
impl Says {
    fn poll<T>(&self) -> Poll<io::Result<T>> {
        self.0
            .map_or(Poll::Pending, |kind| Poll::Ready(Err(kind.into())))
    }
}
#[cfg(test)]
impl AsyncRead for Says {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll()
    }
}
#[cfg(test)]
impl AsyncWrite for Says {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.poll()
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll()
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll()
    }
}

pub(crate) mod blocking;

#[cfg(feature = "tokio")]
pub(crate) mod tokio;

#[cfg(test)]
mod tests;

fn connector_origin(url: &WsUrl) -> Result<straumr_http::OriginHost, crate::UrlError> {
    straumr_http::OriginHost::from_parts(
        url.scheme().transport().into(),
        url.authority(),
        url.target(),
    )
    .map_err(|_| crate::UrlError::Connector)
}

#[test]
fn settings_dialer() {
    let d = Dialer::new();
    let defaults = DialOptions::default();
    assert_eq!(d.timeout, Dialer::DEFAULT_TIMEOUT);
    assert_eq!(d.options.keepalive, defaults.keepalive);
    assert_eq!(d.options.attempt_delay, defaults.attempt_delay);
}
