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
use straumr_base::entropy::{EntropySource, OsRng};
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

/// Failure of one dial, correlated with connector and WebSocket events.
#[derive(Debug)]
pub struct DialFailure {
    /// Absent when the runtime or destination failed validation before context creation.
    pub connection: Option<straumr_base::ids::ConnectionId>,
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}
impl straumr_base::QuotesNobody for DialFailure {}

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
    clock: Option<Arc<dyn Clock>>,
    entropy: Arc<dyn EntropySource>,
    timeout: Timeout,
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
        .with_direct_tls(TlsPolicy::default())
        .unwrap();
    assert!(format!("{direct:?}").contains("custom_connector: false"));
    let text = format!("{dialer:?} {dialer:#?}");
    assert!(text.contains("custom_connector: true") && text.contains("attempt_delay"));
    assert!(!text.contains("192.0.2.7") && !text.contains("29741"));
}

#[test]
fn upgrade_io_names_the_failed_operation() {
    let error = UpgradeIo::from_stream(None, std::io::Error::other("peer"));
    let failure = DialError::Io(crate::transport::IoOperation::Read, error);
    assert_eq!(failure.to_string(), "reading the WebSocket stream failed");
}

/// A stream failure while waiting for the WebSocket upgrade.
pub struct UpgradeIo {
    peer: Option<TlsPeer>,
    error: straumr_base::panics::Contained<io::Error>,
}
impl UpgradeIo {
    fn from_stream(peer: Option<TlsPeer>, error: io::Error) -> Self {
        Self {
            peer,
            error: straumr_base::panics::Contained::new(error),
        }
    }
    /// The TLS failure and the peer of the stream that reported it.
    pub fn tls(&self) -> Option<(TlsPeer, &TlsError)> {
        Some((
            self.peer?,
            straumr_tls::StreamFailure::of(&self.error).tls()?,
        ))
    }
    /// Whether the stream ended before the upgrade completed.
    pub fn truncated(&self) -> bool {
        self.error.kind() == io::ErrorKind::UnexpectedEof
            || matches!(
                straumr_tls::StreamFailure::of(&self.error),
                straumr_tls::StreamFailure::Truncated(_)
            )
    }
}
impl fmt::Debug for UpgradeIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        straumr_base::Shown::new(&*self.error).fmt(f)
    }
}
impl fmt::Display for UpgradeIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.truncated() {
            "the stream ended during the upgrade"
        } else {
            "the upgrade stream failed"
        })
    }
}
impl std::error::Error for UpgradeIo
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.error)
    }
}
impl straumr_base::QuotesNobody for UpgradeIo {}

/// The connector is asked once more when the deadline is over, and what it says then counts.
#[test]
fn a_refused_login_is_told_also_when_the_time_is_over() {
    use straumr_dial::{Connect, ConnectReason, LoginRefusal};
    struct Refusing(Arc<straumr_test_support::HandClock>);
    impl Connector for Refusing {
        fn connect(&self, _: Target) -> Connect<'_> {
            Box::pin(async move {
                self.0.advance(Dialer::DEFAULT_TIMEOUT);
                Err(ConnectError::new(ConnectReason::AuthenticationRejected))
            })
        }
    }
    let clock = straumr_test_support::HandClock::new();
    let dialer = Dialer::new()
        .with_clock(clock.handle())
        .with_connector(Arc::new(Refusing(clock)));
    let options = crate::opening::client::ClientHandshake::template();
    let failure = crate::blocking::dial("ws://a.test/", &options, &dialer).err();
    let reason = failure.unwrap().reason;
    assert_eq!(reason.login_refusal(), Some(LoginRefusal::Rejected));
    assert_eq!(DialError::UpgradeTimeout.login_refusal(), None);
}

#[test]
fn upgrade_io_keeps_foreign_payloads_contained() {
    use straumr_test_support::hostile::Payload;
    for depth in 0..4 {
        let error = UpgradeIo::from_stream(None, io::Error::other(Payload::depth(depth)));
        let source = std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap();
        assert!(source.get_ref().unwrap().is::<Payload>());
        drop(error);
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
            entropy: Arc::new(OsRng),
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
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Draws the opening nonce and the connection's masking keys from `source` instead of
    /// the system's [`OsRng`]. TLS has a source of its own:
    /// [`TlsPolicy::with_entropy`].
    #[must_use]
    pub fn with_entropy(mut self, source: Arc<dyn EntropySource>) -> Self {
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
    pub fn with_connector(mut self, connector: Arc<dyn Connector>) -> Self {
        self.route = Route::Custom(connector);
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

    fn prepare(
        &self,
        url: &str,
        handshake: &crate::opening::client::ClientOptions,
        driver: Driver,
    ) -> Result<Opening, DialFailure> {
        let clock = self
            .clock
            .clone()
            .or_else(|| driver.try_clock())
            .ok_or_else(|| DialFailure {
                connection: None,
                reason: DialError::Runtime,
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
                crate::opening::client::PreparationError::Config(e) => DialError::Config(e),
                crate::opening::client::PreparationError::Setup(e) => DialError::ConnectionSetup(e),
            },
        })?;
        let target = Target {
            origin,
            address: self.address,
            preferred_protocol: HttpProtocol::Http1,
            context,
            driver,
            deadline,
            requirement: straumr_dial::RouteRequirement::Tunnel,
        };
        Ok(Opening { target, client })
    }

    fn open_blocking(
        &self,
        url: &str,
        handshake: &crate::opening::client::ClientOptions,
    ) -> Result<Opened, DialFailure> {
        if self
            .clock
            .as_deref()
            .is_some_and(|clock| !straumr_host::BlockingClock::supports(clock))
        {
            return Err(DialFailure {
                connection: None,
                reason: DialError::BlockingClock,
            });
        }
        let opening = self.prepare(url, handshake, Driver::Blocking)?;
        future::block_on(self.attempt(opening))
    }

    #[cfg(feature = "tokio")]
    async fn open(
        &self,
        url: &str,
        handshake: &crate::opening::client::ClientOptions,
    ) -> Result<Opened, DialFailure> {
        let opening = self.prepare(url, handshake, Driver::Tokio)?;
        // A TLS driver wakes who last waited for a read when it is closed, and with the last close
        // of `DialIo` that can come in the middle of the drop of this future.
        straumr_base::wakers::relayed(self.attempt(opening)).await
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
        let TunnelParts { io, security } = target.connect_tunnel(self.route.connector()).await?;
        let mut io = DialIo::new(io, connection, client, &deadline);
        let tls_peer = security.tls_peer();
        let (driver, protocol) = io
            .open(&deadline)
            .await
            .map_err(|error| upgrade_error(tls_peer, error))?;
        Ok(Opened {
            stream: Connected {
                io: io.into_inner(),
                tls_peer,
                handshake: security.origin_handshake(),
            },
            clock: Arc::clone(deadline.clock()),
            driver,
            protocol,
        })
    }
}

/// By what happened, which has the same name through a proxy. The stage only says
/// where a timeout was.
impl From<ConnectError> for DialError {
    fn from(error: ConnectError) -> Self {
        use straumr_dial::ErrorKind as K;
        match error.kind() {
            K::ConnectTimeout => Self::ConnectorTimeout(error),
            K::TlsSetup => Self::TlsSetup(error),
            K::OriginCertificate => Self::Certificate(error),
            K::OriginTls => Self::Tls(error),
            K::Connect | K::Local(_) => Self::Connect(error),
            K::Invalid
            | K::Proxy
            | K::ProxyCertificate
            | K::ProxyTls
            | K::ProxyAuthenticationRequired
            | K::ProxyAuthenticationRejected
            | K::ProxyDigestRenewalExhausted
            | K::ProxyRefused(_)
            | K::Socks => Self::Connector(error),
        }
    }
}

struct Opening {
    target: Target,
    client: ClientOpening,
}

mod guard;
use guard::DialIo;

/// A server checks our side of a TLS 1.3 handshake only after we are done with it.
/// So what it says then is a failure of TLS too, unlike an end of the stream.
fn upgrade_error(peer: Option<TlsPeer>, error: crate::driver::opening::AnswerError) -> DialError {
    use crate::driver::opening::AnswerError;
    match error {
        AnswerError::Io(operation, e)
        | AnswerError::Stopped(operation, crate::driver::HandBack(e, _)) => {
            if let Some(owner) = peer
                && matches!(
                    straumr_dial::straumr_tls::StreamFailure::of(&e),
                    straumr_dial::straumr_tls::StreamFailure::Tls(_)
                )
            {
                return ConnectError::from_tls(owner, e).into();
            }
            DialError::Io(operation, UpgradeIo::from_stream(peer, e))
        }
        AnswerError::Refused(r) => DialError::Refused(r),
        AnswerError::Response(e) => DialError::Response(e),
        AnswerError::Expired => DialError::UpgradeTimeout,
    }
}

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
    clock: Arc<dyn Clock>,
    driver: crate::driver::Session,
    protocol: Option<crate::opening::client::SelectedProtocol>,
}

/// The operation that timed out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The connector step that ran out of time.
    Transport(ConnectorStage),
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
    /// The configured clock depends on an executor.
    BlockingClock,
    /// A Tokio dial requires a current runtime.
    Runtime,
    /// The URL cannot be used. Nothing was dialled.
    Url(UrlError),
    /// The request cannot be sent. Nothing was dialled.
    Config(ConfigError),
    /// The WebSocket connection could not be initialized.
    ConnectionSetup(straumr_base::entropy::EntropyError),
    /// The name lookup or the connection failed, that of a proxy included. The kind
    /// of the error is `Local` if it failed on this host.
    Connect(ConnectError),
    /// The server certificate could not be authenticated.
    Certificate(ConnectError),
    /// TLS with the server failed for another reason. It can have refused the
    /// certificate of this client, which it may say only after the handshake.
    Tls(ConnectError),
    /// The TLS policy for the server or a proxy cannot be used, for example
    /// because its roots do not load. The dial it was for was not made.
    TlsSetup(ConnectError),
    /// The connector failed, in its own words. `ProxyConnector::on_failure`
    /// hears more than fits here.
    Connector(ConnectError),
    /// The server answered with something other than `101`. Redirects are not
    /// followed.
    Refused(Refusal),
    /// The server's answer is not HTTP/1.1, or a `101` that breaks the rules, or its head is larger than
    /// [`crate::ClientHandshake::max_response_head`] or has too many fields.
    Response(ResponseRejected),
    /// The stream broke during the upgrade, or ended.
    Io(crate::transport::IoOperation, UpgradeIo),
    /// The deadline passed during the HTTP upgrade.
    UpgradeTimeout,
    /// The connector timed out before handing over the stream.
    ConnectorTimeout(ConnectError),
}

impl DialError {
    /// The stage supplied by the connector or the subsequent WebSocket upgrade.
    #[must_use]
    pub fn timeout_stage(&self) -> Option<Stage> {
        match self {
            Self::UpgradeTimeout => Some(Stage::Upgrade),
            Self::ConnectorTimeout(error) => Some(Stage::Transport(error.stage())),
            _ => None,
        }
    }

    /// Whether a proxy did not take the login, also if the time ran out as it said so. Do not
    /// send the same one again if so: that can lock the account.
    #[must_use]
    pub fn login_refusal(&self) -> Option<straumr_dial::LoginRefusal> {
        match self {
            Self::Connect(e)
            | Self::Certificate(e)
            | Self::Tls(e)
            | Self::TlsSetup(e)
            | Self::Connector(e)
            | Self::ConnectorTimeout(e) => e.login_refusal(),
            _ => None,
        }
    }

    /// The TLS error behind this one, and whether it is of the TLS with the
    /// server or with a proxy, if that is known.
    #[must_use]
    pub fn tls(&self) -> Option<(TlsPeer, &TlsError)> {
        match self {
            Self::Connect(e)
            | Self::Certificate(e)
            | Self::Tls(e)
            | Self::TlsSetup(e)
            | Self::Connector(e)
            | Self::ConnectorTimeout(e) => e.tls(),
            Self::Io(_, e) => e.tls(),
            _ => None,
        }
    }
}

impl fmt::Debug for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, field): (_, &dyn fmt::Debug) = match self {
            Self::BlockingClock => return f.write_str("BlockingClock"),
            Self::Runtime => return f.write_str("Runtime"),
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
            Self::BlockingClock => f.write_str("a blocking dial needs an independent clock"),
            Self::Runtime => f.write_str("a Tokio runtime is required"),
            Self::Url(_) => f.write_str("the URL cannot be used"),
            Self::Config(_) => f.write_str("the request cannot be sent"),
            Self::ConnectionSetup(_) => f.write_str("the WebSocket could not be set up"),
            Self::Connect(_) => f.write_str("the server could not be reached"),
            Self::Certificate(_) => f.write_str("the server is not trusted"),
            Self::Tls(_) => f.write_str("TLS with the server failed"),
            Self::TlsSetup(_) => f.write_str("no TLS session could be prepared"),
            Self::Connector(_) => f.write_str("the connector failed"),
            Self::Refused(r) => core::fmt::Display::fmt(r, f),
            Self::Response(e) => f.write_str(e.summary()),
            Self::Io(operation, _) => f.write_str(operation.failure()),
            Self::UpgradeTimeout => f.write_str("timed out waiting for the upgrade"),
            Self::ConnectorTimeout(error) => f.write_str(match error.stage() {
                ConnectorStage::Resolve => "timed out looking up the host",
                ConnectorStage::Dial => "timed out connecting",
                ConnectorStage::Tls => "timed out setting up TLS",

                ConnectorStage::Connector => "timed out in the connector",
            }),
        }
    }
}

impl std::error::Error for DialError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Url(e) => Some(e),
            Self::Config(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Connect(e)
            | Self::Tls(e)
            | Self::TlsSetup(e)
            | Self::Certificate(e)
            | Self::Connector(e) => Some(e),
            Self::ConnectionSetup(e) => Some(e),
            Self::Io(_, e) => Some(e),
            Self::BlockingClock | Self::Runtime | Self::UpgradeTimeout => None,
            Self::ConnectorTimeout(error) => Some(error),
            Self::Refused(_) => None,
        }
    }
}
impl straumr_base::QuotesNobody for DialError {}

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

#[test]
fn settings_dialer() {
    let d = Dialer::new();
    let defaults = DialOptions::default();
    assert_eq!(d.timeout, Timeout::After(Dialer::DEFAULT_TIMEOUT));
    assert_eq!(d.options.keepalive, defaults.keepalive);
    assert_eq!(d.options.attempt_delay, defaults.attempt_delay);
}
