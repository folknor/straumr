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
use straumr_base::panics::{contain, discard};
use straumr_crypto::rng::{EntropySource, OsRng};
use straumr_http::{
    ConnectStage, Connector, DialContext, DialOptions, Direct, Driver, Duplex, Error as HttpError,
    ErrorKind, InvalidRequest, LocalKind, Protocol, Resolver, Target, TlsPeer, TlsPolicy,
    Transport, TransportRoute,
    socket::DnsPool,
    straumr_tls::tls::{Error as TlsError, HandshakeInfo},
};
use straumr_time::{Clock, Cutoff, poll_stream};

use crate::{
    ClientHandshake, ClientOpening, Error, Refusal,
    conn::Connection,
    error::{ConfigError, ResponseRejected, UrlError},
    opening::{self, OpeningIo},
    url::WsUrl,
};

/// How connections are opened: the route, the TLS trust, and the deadline.
/// Keep one for many connections; clones share the loaded trust roots.
///
/// Pass it to [`blocking::dial`](crate::blocking::dial) or, with the `tokio`
/// feature, `tokio::dial`. By default a connection goes straight to the
/// server and trusts the root sets compiled into straumr-tls across the
/// dependency graph. With neither `webpki-roots` nor `native-roots`, `wss`
/// fails with [`DialError::TlsSetup`] before dialling unless
/// [`with_tls`](Self::with_tls) supplies another policy.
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
    connector: Arc<dyn Connector>,
    clock: Option<Arc<dyn Clock>>,
    entropy: Arc<dyn EntropySource>,
    timeout: Duration,
    options: DialOptions,
    address: Option<SocketAddr>,
}

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialer")
            .field("timeout", &self.timeout)
            .field("tcp_keepalive", &self.options.keepalive)
            .field("address", &self.address)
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
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

    /// A direct route, 30 seconds to be ready, TCP keepalive after 60.
    ///
    /// # Examples
    ///
    /// See [`Dialer`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            connector: Arc::new(Direct::default()),
            clock: None,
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

    /// Goes straight to the server and authenticates it by `policy`: other
    /// roots, another verifier, a client identity. Replaces a connector.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_tls::tls::{RootCertStore, Trust};
    /// use straumr_ws::{Dialer, TlsPolicy};
    ///
    /// fn dialer(private_ca: &str) -> Result<Dialer, Box<dyn std::error::Error>> {
    ///     let mut roots = RootCertStore::new();
    ///     roots.add_pem(private_ca)?;
    ///     Ok(Dialer::new().with_tls(TlsPolicy::with_trust(Trust::roots(roots)?)))
    /// }
    /// ```
    #[must_use]
    pub fn with_tls(mut self, policy: TlsPolicy) -> Self {
        self.connector = Arc::new(Direct(policy));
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
        self.connector.check().map_err(DialError::from)
    }

    /// Opens streams through `connector`, such as the `HttpConnector` of
    /// `straumr-proxy`, which finds the proxy and tunnels through it. TLS is
    /// the connector's then, and so is the trust. Replaces
    /// [`with_tls`](Self::with_tls).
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
        self.connector = connector;
        self
    }

    /// Idle time before TCP probes the peer. Not the WebSocket
    /// [`Keepalive`](crate::Keepalive), which the handshake carries.
    /// `None` and [`Duration::MAX`] leave them to the system. Any other time is
    /// rounded and capped as in [`Config::tcp_keepalive`](straumr_http::Config::tcp_keepalive).
    ///
    /// # Examples
    ///
    /// ```
    /// let dialer = straumr_ws::Dialer::new().with_tcp_keepalive(None);
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_tcp_keepalive(mut self, idle: Option<Duration>) -> Self {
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
        handshake: &ClientHandshake,
        driver: Driver,
    ) -> Result<Opening, DialError> {
        let clock = self.clock.clone().unwrap_or_else(|| driver.clock());
        let deadline = Cutoff::after(clock, self.timeout);
        // All that can be wrong with the request, before anything is dialled.
        let url = WsUrl::parse(url).map_err(DialError::Url)?;
        let source = Arc::clone(&self.entropy);
        // One number for the connection and for the WebSocket on it.
        let context = DialContext::new(self.options.clone());
        let (host, path) = (url.authority(), url.target());
        let client = ClientOpening::numbered(handshake, host, path, source, context.connection())
            .map_err(opening_error)?;
        let target = Target {
            origin: url.origin,
            address: self.address,
            preferred_protocol: Protocol::Http1,
            context,
            driver,
            deadline,
            requirement: straumr_http::RouteRequirement::Tunnel,
        };
        Ok(Opening { target, client })
    }

    fn open_blocking(&self, url: &str, handshake: &ClientHandshake) -> Result<Opened, DialError> {
        let opening = self.prepare(url, handshake, Driver::Blocking)?;
        future::block_on(self.establish(opening))
    }

    #[cfg(feature = "tokio")]
    async fn open(&self, url: &str, handshake: &ClientHandshake) -> Result<Opened, DialError> {
        let opening = self.prepare(url, handshake, Driver::Tokio)?;
        let mut work = std::pin::pin!(self.establish(opening));
        // Declared after the work, so that it is dropped before it.
        let relay = Relay::default();
        poll_fn(|cx| relay.poll(cx, work.as_mut())).await
    }

    async fn establish(&self, opening: Opening) -> Result<Opened, DialError> {
        let Opening { target, client } = opening;
        let deadline = target.deadline.clone();
        #[cfg(feature = "tokio")]
        let driver = target.driver;
        let Transport {
            // Declared before the stream, so that it is dropped after it. The route can hold the
            // turn to try a password at a proxy, and nothing may go out once another has that.
            route,
            io,
            tls_peer,
            origin_handshake: handshake,
        } = target.connect(self.connector.as_ref()).await?;
        let mut io = DialIo {
            io: Some(io),
            request_unflushed: false,
            failed: false,
            deadline: &deadline,
            #[cfg(feature = "tokio")]
            driver,
        };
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
        let late = DialError::Timeout {
            stage: Stage::Upgrade,
            source: None,
        };
        let (connection, protocol) = deadline.race(upgrade, late).await?;
        Ok(Opened {
            io: io.into_inner(),
            tls_peer,
            handshake,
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
            ErrorKind::ConnectTimeout => Self::Timeout {
                stage: match error.connect_stage() {
                    Some(ConnectStage::Resolve) => Stage::Resolve,
                    Some(ConnectStage::Dial) => Stage::Connect,
                    Some(ConnectStage::Tls) => Stage::Tls,
                    _ => Stage::Connector,
                },
                source: Some(error),
            },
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

/// The stream until the connection on it is open. If the dial comes to nothing, whichever way,
/// the drop of this makes one attempt to close it: a TLS peer can tell by the `close_notify` that
/// the end was meant (RFC 8446 section 6.1).
///
/// There is no attempt while a part of the request may still wait in the stream, since a
/// close can send that, and it can hold a password. Nor is there one after a failure, also
/// where the server's refusal was found behind that. What TLS itself still owes, such as the
/// answer to a key update, may go out.
struct DialIo<'a> {
    /// Taken only by what consumes this.
    io: Option<Box<dyn Duplex>>,
    /// From the first attempt to write until a flush has succeeded.
    request_unflushed: bool,
    failed: bool,
    deadline: &'a Cutoff,
    #[cfg(feature = "tokio")]
    driver: Driver,
}

impl DialIo<'_> {
    /// For the user of the connection, who decides about its end from now on.
    fn into_inner(mut self) -> Box<dyn Duplex> {
        self.io.take().expect("only a consumed stream is taken")
    }

    fn call<T>(
        &mut self,
        poll: impl FnOnce(Pin<&mut Box<dyn Duplex>>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let io = self.io.as_mut().expect("only a consumed stream is taken");
        let result = poll(Pin::new(io));
        if let Poll::Ready(Err(e)) = &result {
            self.failed |= e.kind() != io::ErrorKind::Interrupted;
        }
        result
    }
}

impl Drop for DialIo<'_> {
    fn drop(&mut self) {
        let Some(mut io) = self.io.take() else {
            return;
        };
        // It can be a stream of the caller's. If it panics, that must not take the place of the
        // error that is being returned, nor come out of the drop of a future. While this thread
        // unwinds the stream is only dropped.
        if !self.request_unflushed && !self.failed && !std::thread::panicking() {
            contain(|| {
                let mut cx = Context::from_waker(Waker::noop());
                // Whether it worked makes no difference to anybody.
                drop(Pin::new(&mut io).poll_close(&mut cx));
            });
        }
        discard(io);
    }
}

/// Between the work of a future that can be dropped at any time and the task that polls it.
///
/// Whatever that work registers for a wake, at any depth, is the waker of this. A TLS driver
/// wakes who last waited for a read when it is closed, and with the last close of [`DialIo`]
/// that can come in the middle of the drop of the future. Its executor may hold a lock then. So
/// this is dropped before the work, and from then on there is nobody to wake.
#[cfg(feature = "tokio")]
#[derive(Default)]
struct Relay(Arc<Slot>);

/// The task to wake. No waker is called, cloned or dropped with this locked.
#[cfg(feature = "tokio")]
#[derive(Default)]
struct Slot(straumr_base::Lock<Option<Waker>>);

#[cfg(feature = "tokio")]
impl Relay {
    fn poll<F: Future>(&self, cx: &Context<'_>, work: Pin<&mut F>) -> Poll<F::Output> {
        // Before the poll, since that can wake at once.
        let task = cx.waker().clone();
        let before = self.0.0.lock().replace(task);
        drop(before);
        let waker = Waker::from(Arc::clone(&self.0));
        work.poll(&mut Context::from_waker(&waker))
    }
}

/// Of the one handle and not of the slot, which lives as long as anybody has its waker.
#[cfg(feature = "tokio")]
impl Drop for Relay {
    fn drop(&mut self) {
        let task = self.0.0.lock().take();
        discard(task);
    }
}

#[cfg(feature = "tokio")]
impl std::task::Wake for Slot {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let task = self.0.lock().take();
        if let Some(task) = task {
            task.wake();
        }
    }
}

impl OpeningIo for DialIo<'_> {
    fn poll_read(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        self.call(|io| io.poll_read(cx, chunk))
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.request_unflushed = true;
        self.call(|io| io.poll_write(cx, bytes))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = self.call(|io| io.poll_flush(cx));
        if matches!(flushed, Poll::Ready(Ok(()))) {
            self.request_unflushed = false;
        }
        flushed
    }

    fn cutoff(&self) -> Option<&Cutoff> {
        Some(self.deadline)
    }

    #[cfg(feature = "tokio")]
    fn on_tokio(&self) -> bool {
        self.driver == Driver::Tokio
    }
}

/// A server checks our side of a TLS 1.3 handshake only after we are done with it.
/// So what it says then is a failure of TLS too, unlike an end of the stream.
fn upgrade_error(peer: Option<TlsPeer>, error: Error) -> DialError {
    let Error::Io(e) = error else {
        return opening_error(error);
    };
    let error = HttpError::from_stream(peer, e);
    match error.kind() {
        ErrorKind::Truncated | ErrorKind::Transport => DialError::Io(error),
        _ => error.into(),
    }
}

fn opening_error(error: Error) -> DialError {
    match error {
        Error::Io(e) => DialError::Io(HttpError::from_stream(None, e)),
        Error::Refused(r) => DialError::Refused(r),
        Error::Response(e) => DialError::Response(e),
        Error::Protocol(e) => DialError::ConnectionSetup(e),
        Error::Config(e) => DialError::Config(e),
        Error::Request(_) | Error::Closed => {
            unreachable!("a fresh client opening stops at its first final response")
        }
    }
}

struct Opened {
    io: Box<dyn Duplex>,
    tls_peer: Option<TlsPeer>,
    handshake: Option<HandshakeInfo>,
    /// The one it was opened on.
    clock: Arc<dyn Clock>,
    connection: Connection,
    protocol: Option<String>,
}

/// What was going on when the time ran out.
///
/// # Examples
///
/// See [`DialError`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    /// The name lookup, of the server or of a proxy on the way to it.
    Resolve,
    /// The connection to an address of either, or to a Unix socket.
    Connect,
    /// Building the TLS session or the handshake with the server.
    Tls,
    /// What a connector does besides, such as choosing a proxy and getting through
    /// it. Also a connector that does not say closer what it was doing.
    Connector,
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
/// match blocking::dial("http://a.example/", &ClientHandshake::template(), &Dialer::new()) {
///     Err(DialError::Url(e)) => assert_eq!(e, UrlError::InvalidScheme),
///     Err(DialError::Refused(r)) if r.status() == 401 => println!("log in again"),
///     Err(DialError::Certificate(_)) => println!("not trusted"),
///     Err(DialError::Timeout { stage, .. }) => println!("too slow: {stage:?}"),
///     other => println!("{other:?}"),
/// }
/// ```
///
/// `Debug` quotes no foreign error, see [`Error`].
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
    /// [`ClientHandshake::max_response_head`] or has too many fields.
    Response(ResponseRejected),
    /// The stream broke during the upgrade, or ended.
    Io(HttpError),
    /// [`Dialer::with_timeout`] passed, or a shorter limit of the connector.
    Timeout {
        /// What was going on.
        stage: Stage,
        /// What the connector says of it. `None` during the upgrade, which no longer
        /// is its business.
        source: Option<HttpError>,
    },
}

impl DialError {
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
            | Self::Io(e) => Some(e),
            Self::Timeout { source, .. } => source.as_ref(),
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
            Self::Io(e) => ("Io", e),
            Self::Timeout { stage, source } => {
                let mut out = f.debug_struct("Timeout");
                out.field("stage", stage).field("source", source);
                return out.finish();
            }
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
            Self::Io(_) => f.write_str("the stream broke during the upgrade"),
            Self::Timeout { stage, .. } => f.write_str(match stage {
                Stage::Resolve => "timed out looking up the host",
                Stage::Connect => "timed out connecting",
                Stage::Tls => "timed out setting up TLS",
                Stage::Connector => "timed out in the connector",
                Stage::Upgrade => "timed out waiting for the upgrade",
            }),
        }
    }
}

impl std::error::Error for DialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Url(e) => Some(e),
            Self::Config(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Connect(e)
            | Self::Io(e)
            | Self::Tls(e)
            | Self::TlsSetup(e)
            | Self::Certificate(e)
            | Self::Connector(e) => Some(e),
            Self::ConnectionSetup(e) => Some(e),
            Self::Timeout { source, .. } => source.as_ref().map(|e| e as _),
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

pub(crate) mod blocking {
    use super::*;
    use crate::blocking::{Punctual, Sealed, WebSocket};
    use std::{
        task::{Wake, ready},
        time::Instant,
    };
    use straumr_base::Lock;
    use straumr_time::{Asked, Deadline, Until, Waits, Watch, Way, ask};

    /// Opens a connection to a `ws://` or `wss://` URL and returns it ready
    /// to use, with the subprotocol the server selected.
    ///
    /// `handshake` carries the subprotocols, headers, `Origin`, limits and
    /// keepalive. It can be used again: every call sends a fresh nonce in
    /// place of its own.
    ///
    /// In async Tokio code, run both `dial` and all operations on the returned
    /// WebSocket inside `tokio::task::spawn_blocking` to avoid blocking a task
    /// that must yield before a TLS read can resume.
    ///
    /// The deadline of `dialer` ends with this call. After it the keepalive runs by itself
    /// while [`WebSocket::read`] waits. [`Stream::set_read_timeout`] on
    /// [`get_mut`](WebSocket::get_mut) is for a read that is to return before anything comes.
    ///
    /// # Errors
    ///
    /// [`DialError`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, Dialer, Message, blocking};
    ///
    /// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    /// # let addr = listener.local_addr()?;
    /// # let server = std::thread::spawn(move || {
    /// #     let mut ws = blocking::accept(
    /// #         blocking::TimedSocket::new(listener.accept().unwrap().0).unwrap(),
    /// #     )
    /// #     .unwrap();
    /// #     ws.send_text("hello").unwrap();
    /// # });
    /// let url = format!("ws://{addr}/devtools/page/1");
    /// let (mut ws, _) = blocking::dial(&url, &ClientHandshake::template(), &Dialer::new())?;
    /// assert_eq!(ws.read()?, Message::text("hello"));
    /// # server.join().unwrap();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn dial(
        url: &str,
        handshake: &ClientHandshake,
        dialer: &Dialer,
    ) -> Result<(WebSocket<Stream>, Option<String>), DialError> {
        let opened = dialer.open_blocking(url, handshake)?;
        let stream = Stream {
            io: opened.io,
            tls_peer: opened.tls_peer,
            handshake: opened.handshake,
            clock: Arc::clone(&opened.clock),
            read_timeout: None,
            write_timeout: None,
            shut_already: false,
            waits: Waits::default(),
            wakes: Arc::default(),
            room_awaited: false,
        };
        let ws = WebSocket::from_upgraded_with_clock(stream, &[], opened.connection, opened.clock);
        Ok((ws, opened.protocol))
    }

    /// The stream of a connection made by [`dial`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use straumr_ws::{ClientHandshake, Dialer, blocking};
    /// use std::time::Duration;
    ///
    /// let (mut ws, _) = blocking::dial("ws://a.example/", &ClientHandshake::template(), &Dialer::new())?;
    /// ws.get_mut().set_read_timeout(Some(Duration::from_secs(5)));
    /// match ws.read() {
    ///     Err(e) if e.is_timeout() => println!("nothing yet"),
    ///     other => println!("{other:?}"),
    /// }
    /// # Ok::<(), straumr_ws::DialError>(())
    /// ```
    pub struct Stream {
        io: Box<dyn Duplex>,
        tls_peer: Option<TlsPeer>,
        handshake: Option<HandshakeInfo>,
        clock: Arc<dyn Clock>,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
        /// The stream says that it is shut down: the peer closed first. An
        /// earlier write that failed so is told of by its flush.
        shut_already: bool,
        waits: Waits,
        wakes: Arc<Wakes>,
        /// Output has pended and not gone on since.
        room_awaited: bool,
    }

    /// Counts what wakes the polls that are made while nothing may wait. Nobody
    /// polls or wakes anything with this locked.
    #[derive(Default)]
    struct Wakes(Lock<Count>);
    #[derive(Default)]
    struct Count {
        wakes: u64,
        /// Of these a wait has told already.
        told: u64,
        waiter: Option<Waker>,
    }

    impl Wakes {
        fn with<T>(&self, look: impl FnOnce(&mut Count) -> T) -> T {
            look(&mut self.0.lock())
        }

        fn count(&self) -> u64 {
            self.with(|count| count.wakes)
        }

        /// Ready if there was a wake since this was last ready, however long ago.
        fn poll_new(&self, cx: &Context<'_>) -> Poll<()> {
            let waiter = Some(cx.waker().clone());
            let (new, _before) = self.with(|count| {
                let new = count.wakes != count.told;
                count.told = count.wakes;
                (new, std::mem::replace(&mut count.waiter, waiter))
            });
            if new { Poll::Ready(()) } else { Poll::Pending }
        }
    }

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let waiter = self.with(|count| {
                count.wakes = count.wakes.wrapping_add(1);
                count.waiter.take()
            });
            if let Some(waiter) = waiter {
                waiter.wake();
            }
        }
    }

    /// Waits for a wake of either direction, or for the time on the stream's clock.
    struct Woken {
        wakes: Arc<Wakes>,
        clock: Arc<dyn Clock>,
    }

    impl Watch for Woken {
        fn now(&self) -> Instant {
            self.clock.now()
        }

        fn pause(&self, length: Duration) {
            let mut alarm = Cutoff::after(Arc::clone(&self.clock), length).alarm();
            future::block_on(poll_fn(|cx| alarm.poll(cx)));
        }

        fn wait(&self, end: Deadline) -> io::Result<()> {
            let mut alarm = Cutoff::after(Arc::clone(&self.clock), Duration::MAX).alarm();
            alarm.set(end);
            future::block_on(poll_fn(|cx| {
                if self.wakes.poll_new(cx).is_ready() {
                    return Poll::Ready(());
                }
                alarm.poll(cx)
            }));
            Ok(())
        }
    }

    impl fmt::Debug for Stream {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Stream")
                .field("read_timeout", &self.read_timeout)
                .field("write_timeout", &self.write_timeout)
                .finish_non_exhaustive()
        }
    }

    impl Stream {
        /// Whose TLS [`Error::tls`] is about for this stream: the server's for
        /// `wss`, that of the proxy for `ws` through an `https` proxy. `None`
        /// without TLS, or if the connector did not say.
        #[must_use]
        pub fn tls_peer(&self) -> Option<TlsPeer> {
            self.tls_peer
        }

        /// What the TLS handshake with the server settled: the version, the cipher
        /// suite, the group of the key exchange and more. `None` for `ws`, or if the
        /// connector did not say.
        #[must_use]
        pub fn handshake(&self) -> Option<HandshakeInfo> {
            self.handshake
        }

        /// The longest one read waits on the clock of the
        /// [`Dialer`](Dialer::with_clock), after which it is
        /// [`TimedOut`](io::ErrorKind::TimedOut) and can be made again.
        /// `None` and [`Duration::MAX`] both wait without a limit.
        ///
        /// A stream of a [`Connector`] may be interrupted, or pend and wake itself to give others
        /// a turn, though it has input. When the time is up a read looks once more, and again
        /// each time that happens, but only so often. Input behind more of these turns can be
        /// taken for silence.
        ///
        /// # Examples
        ///
        /// See [`Stream`].
        pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
            self.read_timeout = timeout;
        }

        /// The same for one write or flush, which is then
        /// [`WouldBlock`](io::ErrorKind::WouldBlock) and took no bytes. Any
        /// other error of theirs is the end of the stream.
        ///
        /// # Examples
        ///
        /// See [`Stream`].
        pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
            self.write_timeout = timeout;
        }

        /// Ends the stream: a TLS close, then that of the socket, within the
        /// write timeout. [`WebSocket::shutdown`] does this in its place, and waits
        /// for the peer too. When that timeout passes the close may have begun:
        /// nothing more can be written, and another call goes on with it.
        ///
        /// # Errors
        ///
        /// [`WouldBlock`](io::ErrorKind::WouldBlock) for the timeout, or what
        /// the stream reports, as the failure of an earlier write.
        ///
        /// # Examples
        ///
        /// ```no_run
        /// # use straumr_ws::{ClientHandshake, Dialer, blocking};
        /// let (mut ws, _) = blocking::dial("ws://a.example/", &ClientHandshake::template(), &Dialer::new())?;
        /// ws.finish()?;
        /// ws.into_inner().shutdown()?;
        /// # Ok::<(), Box<dyn std::error::Error>>(())
        /// ```
        pub fn shutdown(&mut self) -> io::Result<()> {
            let mut shut = self.shut_already;
            let result = self.output(|mut io, cx| {
                if !shut {
                    match ready!(io.as_mut().poll_close(cx)) {
                        Err(e) if e.kind() == io::ErrorKind::NotConnected => shut = true,
                        closed => return Poll::Ready(closed),
                    }
                }
                io.poll_flush(cx)
            });
            self.shut_already = shut;
            result
        }

        fn until(&self, way: Way, timeout: Option<Duration>) -> Until {
            let timeout = timeout.unwrap_or(Duration::MAX);
            let own = Cutoff::after(Arc::clone(&self.clock), timeout).end();
            self.waits.until(way, own, &self.clock)
        }

        fn output<T>(
            &mut self,
            mut poll: impl FnMut(Pin<&mut Box<dyn Duplex>>, &mut Context<'_>) -> Poll<io::Result<T>>,
        ) -> io::Result<T> {
            let until =
                (!self.waits.suspended()).then(|| self.until(Way::Write, self.write_timeout));
            let io = &mut self.io;
            let poll = |cx: &mut Context<'_>| poll(Pin::new(&mut *io), cx);
            let done = match until {
                None => attempt(&self.wakes, || false, poll).ok_or_else(|| self.waits.no_room()),
                Some(until) => {
                    let done = wait(&self.wakes, &self.clock, until.end(), until.bar(), poll);
                    done.ok_or_else(|| self.waits.no_room_by(&until))
                }
            };
            match done {
                Err(no_room) => {
                    self.room_awaited = true;
                    Err(no_room)
                }
                Ok(done) => {
                    // The success takes the wake with it that a wait for room counts
                    // on, and more may be waiting for that room than this call knows.
                    if self.room_awaited && done.is_ok() {
                        self.room_awaited = false;
                        self.wakes.wake_by_ref();
                    }
                    done
                }
            }
        }
    }

    /// Polls without waiting. None if there is nothing now, or once it is `barred`.
    ///
    /// A stream that was interrupted or gives up its turn has not said that there is nothing,
    /// so it is asked again. It says so itself, or only wakes whoever polls it.
    fn attempt<T>(
        wakes: &Arc<Wakes>,
        barred: impl Fn() -> bool,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Option<io::Result<T>> {
        let waker = Waker::from(Arc::clone(wakes));
        let mut cx = Context::from_waker(&waker);
        // This has to end even if more input remains behind those turns.
        for _ in 0..crate::tuning::TURN {
            if barred() {
                break;
            }
            let before = wakes.count();
            match ask(&mut cx, |cx| poll_stream(poll(cx), cx)) {
                Asked::Ready(done) => return Some(done),
                Asked::Nothing if wakes.count() == before => break,
                Asked::Nothing | Asked::PutOff => {}
            }
        }
        None
    }

    /// Only a poll is ever abandoned. One that was pending took none of the
    /// caller's bytes and gave none, but the stream may have moved: TLS sends
    /// what it still holds and begins its close before it waits. It keeps how
    /// far it got, so the same call made again goes on from there. None says that
    /// the time is over. A look that begins after that comes first, since the process can
    /// have been stopped behind the one before. Past `bar`, which is not before `end`, there
    /// is none, and nothing is polled. What the stream itself calls a timeout is its end.
    fn wait<T>(
        wakes: &Arc<Wakes>,
        clock: &Arc<dyn Clock>,
        end: Deadline,
        bar: Deadline,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Option<io::Result<T>> {
        let mut alarm = Cutoff::after(Arc::clone(clock), Duration::MAX).alarm();
        alarm.set(end);
        let passed = |end: Deadline| end != Deadline::NEVER && end.passed(clock.now());
        let done = future::block_on(poll_fn(|cx| {
            if passed(end) {
                return Poll::Ready(None);
            }
            // The stream comes before the alarm. A ready write has taken
            // bytes the caller would send twice if Cutoff::race turned
            // that success into a timeout.
            if let Poll::Ready(done) = poll_stream(poll(cx), cx) {
                return Poll::Ready(Some(done));
            }
            alarm.poll(cx).map(|()| None)
        }));
        done.or_else(|| attempt(wakes, || passed(bar), poll))
    }

    impl Punctual for Stream {}
    impl Sealed for Stream {
        /// That of the socket too, which cannot be reached by itself.
        fn say_goodbye(&mut self) -> io::Result<()> {
            self.shutdown()
        }
        fn shut_output(&self) -> io::Result<()> {
            Ok(())
        }
        fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
            io::Read::read(self, chunk)
        }
    }

    impl io::Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let until = self.until(Way::Read, self.read_timeout);
            let io = &mut self.io;
            let poll = |cx: &mut Context<'_>| Pin::new(&mut *io).poll_read(cx, buf);
            let suspended = self.waits.suspended();
            let done = if suspended {
                let done = attempt(&self.wakes, || false, poll);
                if done.is_none() {
                    self.waits.no_input(&until, || {
                        // budget: fixed: two handles in a box
                        Box::new(Woken {
                            wakes: Arc::clone(&self.wakes),
                            clock: Arc::clone(&self.clock),
                        })
                    });
                }
                done
            } else {
                // What has come by the end is found, whatever may be written then.
                wait(&self.wakes, &self.clock, until.end(), Deadline::NEVER, poll)
            };
            done.unwrap_or_else(|| {
                Err(if suspended || until.bounded() {
                    self.waits.nothing_by(&until)
                } else {
                    io::ErrorKind::TimedOut.into()
                })
            })
        }
    }

    impl io::Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output(|io, cx| io.poll_write(cx, buf))
        }

        fn flush(&mut self) -> io::Result<()> {
            self.output(AsyncWrite::poll_flush)
        }
    }

    /// Its own time running out is a call to go on, and what the stream below
    /// calls a timeout is not. TLS says it in a read too, of an answer that it
    /// could not send.
    #[test]
    fn only_its_own_time_can_be_waited_out() {
        use io::{ErrorKind, Read, Write};

        let over = Some(ErrorKind::ConnectionAborted);
        for (says, read, write, close) in [
            (
                None,
                Some(ErrorKind::TimedOut),
                Some(ErrorKind::WouldBlock),
                Some(ErrorKind::WouldBlock),
            ),
            (
                Some(ErrorKind::Interrupted),
                Some(ErrorKind::TimedOut),
                Some(ErrorKind::WouldBlock),
                Some(ErrorKind::WouldBlock),
            ),
            (Some(ErrorKind::TimedOut), over, over, over),
            (Some(ErrorKind::WouldBlock), over, over, over),
            // A failed write that nobody has heard of, and no mere late close.
            (
                Some(ErrorKind::NotConnected),
                Some(ErrorKind::NotConnected),
                Some(ErrorKind::NotConnected),
                Some(ErrorKind::NotConnected),
            ),
        ] {
            // budget: fixed: one error kind in a box
            let mut stream = Stream {
                io: Box::new(Says(says)),
                tls_peer: None,
                handshake: None,
                clock: Driver::Blocking.clock(),
                read_timeout: Some(Duration::from_millis(1)),
                write_timeout: Some(Duration::from_millis(1)),
                shut_already: false,
                waits: Waits::default(),
                wakes: Arc::default(),
                room_awaited: false,
            };
            let kind = |result: io::Result<()>| result.err().map(|e| e.kind());
            assert_eq!(kind(stream.read(&mut [0]).map(drop)), read);
            assert_eq!(kind(stream.write(b"x").map(drop)), write);
            assert_eq!(kind(stream.flush()), write);
            assert_eq!(kind(stream.shutdown()), close);
        }
    }

    #[cfg(test)]
    fn stream(io: impl Duplex + 'static) -> Stream {
        Stream {
            // budget: fixed: one stream of a test
            io: Box::new(io),
            tls_peer: None,
            handshake: None,
            clock: Driver::Blocking.clock(),
            read_timeout: None,
            write_timeout: Some(Duration::ZERO),
            shut_already: false,
            waits: Waits::default(),
            wakes: Arc::default(),
            room_awaited: false,
        }
    }

    /// How a stream puts its caller off.
    #[cfg(test)]
    #[derive(Clone, Copy)]
    enum Off {
        /// It pends, and only wakes whoever polls it.
        Silent,
        Said,
        Cut,
    }
    /// It does so this often, and then has a byte.
    #[cfg(test)]
    struct Yields(usize, Off);
    #[cfg(test)]
    impl Yields {
        fn poll(&mut self, cx: &Context<'_>) -> Poll<io::Result<usize>> {
            if self.0 == 0 {
                return Poll::Ready(Ok(1));
            }
            self.0 -= 1;
            match self.1 {
                Off::Silent => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Off::Said => straumr_time::come_again(cx),
                Off::Cut => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
            }
        }
    }
    #[cfg(test)]
    impl AsyncRead for Yields {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.poll(cx)
        }
    }
    #[cfg(test)]
    impl AsyncWrite for Yields {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    /// A stream that gives up its turn has said nothing yet, and one that does
    /// nothing else ends the call all the same.
    #[test]
    fn a_yield_is_no_silence_and_no_trap() {
        use io::{ErrorKind, Read, Write};
        for (yields, found) in [(40, true), (usize::MAX, false)] {
            let mut stream = stream(Yields(yields, Off::Silent));
            let no_room = stream.write(b"x").unwrap_err();
            let read = straumr_time::without_waiting(&no_room, || stream.read(&mut [0])).unwrap();
            assert_eq!(read.is_ok(), found, "{read:?}");
        }
        let mut stream = stream(Says(Some(ErrorKind::Interrupted)));
        let no_room = stream.write(b"x").unwrap_err();
        let read = straumr_time::without_waiting(&no_room, || stream.read(&mut [0])).unwrap();
        assert_eq!(read.unwrap_err().kind(), ErrorKind::WouldBlock);
    }

    /// Also if the time is up already. One that says nothing else still has an end.
    #[test]
    fn a_read_that_was_put_off_is_no_silence_at_the_end() {
        use io::{ErrorKind, Read};
        for off in [Off::Silent, Off::Said, Off::Cut] {
            for (times, found) in [(3, Ok(1)), (usize::MAX, Err(ErrorKind::TimedOut))] {
                let mut stream = stream(Yields(times, off));
                stream.set_read_timeout(Some(Duration::ZERO));
                assert_eq!(stream.read(&mut [0]).map_err(|e| e.kind()), found);
            }
        }
    }

    /// The process can have been stopped behind a look that found nothing.
    #[test]
    fn what_came_by_the_end_is_found_there() {
        let hand = straumr_test_support::HandClock::new();
        let clock = hand.handle();
        let end = Deadline::after(clock.now(), Duration::from_secs(1));
        let mut looks = 0;
        let done = wait(&Arc::default(), &clock, end, Deadline::NEVER, |_| {
            looks += 1;
            if looks == 1 {
                hand.advance(Duration::from_secs(1));
                return Poll::Pending;
            }
            Poll::Ready(Ok(looks))
        });
        assert_eq!(done.unwrap().unwrap(), 2);
    }

    /// The time can run out during the attempt that is interrupted.
    #[test]
    fn an_interrupted_write_is_not_made_again_past_the_bar() {
        let hand = straumr_test_support::HandClock::new();
        let clock = hand.handle();
        let end = Deadline::after(clock.now(), Duration::from_secs(1));
        let mut calls = 0;
        let done = wait(&Arc::default(), &clock, end, end, |_| {
            calls += 1;
            hand.advance(Duration::from_secs(1));
            Poll::Ready(Err::<(), _>(io::ErrorKind::Interrupted.into()))
        });
        assert!(done.is_none());
        assert_eq!(calls, 1);
    }

    /// A call in between may send what pended. With that the wake is gone that a wait
    /// for room would need, so the wait has to end by itself.
    #[test]
    fn output_that_went_on_ends_the_next_wait() {
        use io::{Read, Write};
        use straumr_time::{Exchanged, Step, exchange};
        struct Quiet;
        impl AsyncRead for Quiet {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for Quiet {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                if bytes.is_empty() {
                    return Poll::Pending;
                }
                Poll::Ready(Ok(bytes.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut stream = stream(Quiet);
        let no_room = stream.write(b"").unwrap_err();
        let mut steps = 0;
        // No read timeout is set: without the wake this would be for ever.
        let ended = exchange(&no_room, |_| {
            steps += 1;
            if steps == 2 {
                return Step::Done(());
            }
            assert!(stream.write(b"").is_err());
            stream.write_all(b"x").unwrap();
            assert!(stream.read(&mut [0]).is_err());
            Step::Blocked
        });
        assert!(matches!(ended, Exchanged::Done(())));
    }

    /// Past the close deadline nothing more is written, and the peer's Close is still found.
    #[test]
    fn a_bound_that_bars_writes_bars_no_read() {
        use io::{ErrorKind, Read, Write};
        let clock = Driver::Blocking.clock();
        let passed = straumr_time::Bound {
            end: Deadline::at(clock.now()),
            clock,
            last_look: false,
            alone: false,
        };
        // budget: fixed: one byte of a test
        let mut stream = stream(futures_lite::io::Cursor::new(vec![42]));
        stream.write_timeout = None;
        let mut operation = straumr_time::Operation::default();
        let mut byte = [0];
        let read = operation.within(Some(passed.clone()), || stream.read(&mut byte));
        assert_eq!((read.unwrap(), byte), (1, [42]));
        let error = operation
            .within(Some(passed), || stream.write(b"x"))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        assert!(operation.cut(&error));
    }

    #[test]
    fn ready_io_wins_even_with_zero_time_left() {
        use std::io::{Read, Write};

        // budget: fixed: a boxed cursor over one byte, with one byte appended
        let mut stream = Stream {
            io: Box::new(futures_lite::io::Cursor::new(vec![42])),
            tls_peer: None,
            handshake: None,
            clock: Driver::Blocking.clock(),
            read_timeout: Some(Duration::ZERO),
            write_timeout: Some(Duration::ZERO),
            shut_already: false,
            waits: Waits::default(),
            wakes: Arc::default(),
            room_awaited: false,
        };
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [42]);
        stream.write_all(&byte).unwrap();
        stream.flush().unwrap();
        stream.shutdown().unwrap();
    }
}

#[cfg(feature = "tokio")]
pub(crate) mod tokio {
    use super::*;
    use crate::tokio::WebSocket;
    use ::tokio::io::ReadBuf;
    use std::task::ready;

    /// Opens a connection to a `ws://` or `wss://` URL and returns it ready
    /// to use, with the subprotocol the server selected. Call it in a runtime
    /// with IO and time enabled, and use the connection in the same one.
    /// Dropping the future gives up the attempt. If the connection was there by then, that tries
    /// once to close it and does not wait: see [`Dialer::with_connector`].
    ///
    /// `handshake` carries the subprotocols, headers, `Origin`, limits and
    /// keepalive. It can be used again: every call sends a fresh nonce in
    /// place of its own.
    ///
    /// # Errors
    ///
    /// [`DialError`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, Dialer, Message, tokio as ws};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    /// # let addr = listener.local_addr()?;
    /// # let server = tokio::spawn(async move {
    /// #     let mut ws = ws::accept(listener.accept().await.unwrap().0).await.unwrap();
    /// #     ws.send("hello").await.unwrap();
    /// # });
    /// let request = ClientHandshake::template().with_header("authorization", b"Bearer t0k3n")?;
    /// let (mut ws, _) = ws::dial(&format!("ws://{addr}/ws"), &request, &Dialer::new()).await?;
    /// assert_eq!(ws.recv().await.transpose()?, Some(Message::text("hello")));
    /// # server.await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dial(
        url: &str,
        handshake: &ClientHandshake,
        dialer: &Dialer,
    ) -> Result<(WebSocket<Stream>, Option<String>), DialError> {
        let opened = dialer.open(url, handshake).await?;
        let clock = opened.clock;
        let stream = Stream {
            io: opened.io,
            tls_peer: opened.tls_peer,
            handshake: opened.handshake,
        };
        let ws = WebSocket::from_upgraded_with_clock(stream, &[], opened.connection, clock);
        Ok((ws, opened.protocol))
    }

    /// The stream of a connection made by [`dial`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::tokio::{Stream, WebSocket};
    ///
    /// struct Push {
    ///     socket: WebSocket<Stream>,
    /// }
    /// ```
    pub struct Stream {
        io: Box<dyn Duplex>,
        tls_peer: Option<TlsPeer>,
        handshake: Option<HandshakeInfo>,
    }

    impl Stream {
        /// Whose TLS [`Error::tls`] is about for this stream: the server's for
        /// `wss`, that of the proxy for `ws` through an `https` proxy. `None`
        /// without TLS, or if the connector did not say.
        #[must_use]
        pub fn tls_peer(&self) -> Option<TlsPeer> {
            self.tls_peer
        }

        /// What the TLS handshake with the server settled: the version, the cipher
        /// suite, the group of the key exchange and more. `None` for `ws`, or if the
        /// connector did not say.
        #[must_use]
        pub fn handshake(&self) -> Option<HandshakeInfo> {
            self.handshake
        }
    }

    impl fmt::Debug for Stream {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Stream").finish_non_exhaustive()
        }
    }

    impl ::tokio::io::AsyncRead for Stream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = ready!(poll_stream(
                Pin::new(&mut self.io).poll_read(cx, buf.initialize_unfilled()),
                cx
            ))?;
            buf.advance(n);
            Poll::Ready(Ok(()))
        }
    }

    impl ::tokio::io::AsyncWrite for Stream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            poll_stream(Pin::new(&mut self.io).poll_write(cx, buf), cx)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            poll_stream(Pin::new(&mut self.io).poll_flush(cx), cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            poll_stream(Pin::new(&mut self.io).poll_close(cx), cx)
        }
    }

    #[test]
    fn the_tokio_stream_never_invites_retry_after_a_transport_timeout() {
        use ::tokio::io::{AsyncRead as _, AsyncWrite as _};
        use io::ErrorKind;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for kind in [
            ErrorKind::TimedOut,
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
        ] {
            let mut stream = Stream {
                // budget: fixed: one error kind in a box
                io: Box::new(Says(Some(kind))),
                tls_peer: None,
                handshake: None,
            };
            let mut io = Pin::new(&mut stream);
            for result in [
                io.as_mut().poll_read(&mut cx, &mut ReadBuf::new(&mut [0])),
                io.as_mut().poll_write(&mut cx, b"x").map_ok(drop),
                io.as_mut().poll_flush(&mut cx),
                io.as_mut().poll_shutdown(&mut cx),
            ] {
                if kind == ErrorKind::Interrupted {
                    assert!(result.is_pending());
                } else {
                    assert!(
                        matches!(result, Poll::Ready(Err(e)) if e.kind() == ErrorKind::ConnectionAborted)
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_rejection_is_a_parse_error() {
        assert_eq!(WsUrl::parse("ws://xn--a/"), Err(crate::UrlError::Connector));
    }

    #[test]
    fn connector_receives_normalized_http_components() {
        for (ws, http) in [
            ("ws://A.example/x?y", "http://a.example/x?y"),
            ("wss://a.example:8443", "https://a.example:8443/"),
            ("ws://a.example:443/", "http://a.example:443/"),
            ("wss://[::ffff:1.2.3.4]/", "https://[::ffff:102:304]/"),
            ("ws://127.0.0.1:9222/d", "http://127.0.0.1:9222/d"),
            (
                "WS://A.example:80//other.example/?",
                "http://a.example//other.example/?",
            ),
            (
                "wss://a.example:443/x/%2e%2e/y?x=1?2",
                "https://a.example/y?x=1?2",
            ),
            ("wss://[::1]:80?next=//b", "https://[::1]:80/?next=//b"),
        ] {
            let mapped = WsUrl::parse(ws).unwrap().origin;
            assert_eq!(mapped.url().as_str(), http);
        }
    }

    #[test]
    fn test_connector_mapping_preserves_routing_and_wire_target() {
        for (input, wire) in [
            ("WS://Example.COM:80?x=%2f", "/?x=%2f"),
            ("wss://example.com:443/a/%2e%2e/b", "/a/%2e%2e/b"),
            ("ws://example.com./a/../b", "/a/../b"),
            ("ws://[2001:db8::1]:9123/%FF?q=+%20", "/%FF?q=+%20"),
            ("ws://127.0.0.1:8888//x", "//x"),
        ] {
            let ws = WsUrl::parse(input).unwrap();
            assert_eq!(ws.origin.url().port_or_known_default(), Some(ws.port()));
            assert!(ws.origin.dial_host().eq_ignore_ascii_case(ws.host()));
            let mut request = Vec::new();
            ClientHandshake::with_nonce([0; 16])
                .write_request(ws.authority(), ws.target(), &mut request)
                .unwrap();
            assert!(request.starts_with(format!("GET {wire} HTTP/1.1\r\n").as_bytes()));
        }
    }

    #[test]
    fn dial_template_draws_nonce_then_mask_batch_from_one_source() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let expected = [16, 1024, 16, 1024];
        let draws = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&draws);
        let dialer =
            Dialer::new().with_entropy(straumr_crypto::rng::entropy_source(move |bytes| {
                let index = observed.fetch_add(1, Ordering::Relaxed);
                assert_eq!(bytes.len(), expected[index]);
                bytes.fill(u8::try_from(index).unwrap());
                Ok(())
            }));
        let template = ClientHandshake::template();
        let prepare = || dialer.prepare("ws://example.test/", &template, Driver::Blocking);
        let first = prepare().unwrap();
        let second = prepare().unwrap();
        for (opening, nonce) in [(first, [0; 16]), (second, [2; 16])] {
            let expected = ClientHandshake::with_nonce(nonce);
            let request = std::str::from_utf8(opening.client.request()).unwrap();
            assert!(request.contains(&format!("\r\nsec-websocket-key: {}\r\n", expected.key())));
        }
        assert_eq!(draws.load(Ordering::Relaxed), expected.len());
    }

    #[test]
    fn test_dial_types_are_send_and_sync() {
        fn both<T: Send + Sync>() {}
        #[cfg(feature = "tokio")]
        fn send<T: Send>(_: &T) {}
        both::<Dialer>();
        both::<DialError>();
        #[cfg(feature = "tokio")]
        send(&Dialer::new().open("", &ClientHandshake::template()));
    }
}
