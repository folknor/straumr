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
#[cfg(feature = "tokio")]
use straumr_base::wakers::CallerWaker;
use straumr_crypto::rng::{EntropySource, OsRng};
use straumr_http::{
    ConnectStage, Connector, DialContext, DialOptions, Direct, Driver, Duplex, Error as HttpError,
    ErrorKind, InvalidRequest, LocalKind, Protocol, Resolver, Target, TlsPeer, Transport,
    TransportRoute,
    socket::DnsPool,
    straumr_tls::tls::{Error as TlsError, HandshakeInfo},
};
use straumr_time::{Clock, Cutoff, over, poll_stream};

use crate::{
    ClientOpening, Error, Refusal,
    conn::Connection,
    error::{ConfigError, ResponseRejected, UrlError},
    opening::{self, OpeningIo},
    url::WsUrl,
};

/// Failure of one dial, correlated with connector and WebSocket events.
#[derive(Debug)]
pub struct DialFailure {
    /// Absent only when the destination failed validation before context creation.
    pub connection: Option<core::num::NonZeroU64>,
    /// The operation that failed and its original error.
    pub reason: DialError,
}
impl fmt::Display for DialFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.reason.fmt(f)
    }
}
impl std::error::Error for DialFailure {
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
    connector: Arc<dyn Connector>,
    custom_connector: bool,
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
            .field("address_override", &self.address.is_some())
            .field("attempt_delay", &self.options.attempt_delay)
            .field("custom_connector", &self.custom_connector)
            .finish_non_exhaustive()
    }
}

#[test]
fn dialer_debug_hides_override() {
    let dialer = Dialer::new()
        .with_address(([192, 0, 2, 7], 29741).into())
        .with_connector(Arc::new(Direct::default()));
    let text = format!("{dialer:?} {dialer:#?}");
    assert!(text.contains("custom_connector: true") && text.contains("attempt_delay"));
    assert!(!text.contains("192.0.2.7") && !text.contains("29741"));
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
            connector: Arc::new(Direct::default()),
            custom_connector: false,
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
        self.connector = connector;
        self.custom_connector = true;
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
        let clock = self.clock.clone().unwrap_or_else(|| driver.clock());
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
        let (host, path) = (url.authority(), url.target());
        let client =
            ClientOpening::numbered(handshake, host, path, source, context.connection().id)
                .map_err(|e| DialFailure {
                    connection: Some(context.connection().id),
                    reason: opening_error(e),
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
        let deadline = target.deadline.clone();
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
            deadline: deadline.clone(),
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
        let late = DialError::UpgradeTimeout;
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

/// The stream until the connection on it is open. If the dial comes to nothing, whichever way,
/// the drop of this makes one attempt to close it: a TLS peer can tell by the `close_notify` that
/// the end was meant (RFC 8446 section 6.1).
///
/// There is no attempt while a part of the request may still wait in the stream, since a
/// close can send that, and it can hold a password. Nor is there one after a failure, also
/// where the server's refusal was found behind that. What TLS itself still owes, such as the
/// answer to a key update, may go out.
struct DialIo {
    /// Taken only by what consumes this.
    io: Option<Box<dyn Duplex>>,
    /// From the first attempt to write until a flush has succeeded.
    request_unflushed: bool,
    failed: bool,
    deadline: Cutoff,
}

impl DialIo {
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
        // What the stream calls a timeout is its end.
        result.map_err(over)
    }
}

impl Drop for DialIo {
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
struct Slot(crate::locks::DialingLock<Option<CallerWaker>>);

#[cfg(feature = "tokio")]
impl Relay {
    fn poll<F: Future>(&self, cx: &Context<'_>, work: Pin<&mut F>) -> Poll<F::Output> {
        // Before the poll, since that can wake at once.
        let task = CallerWaker::new(cx.waker());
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
        drop(task);
    }
}

#[cfg(feature = "tokio")]
impl std::task::Wake for Slot {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let task = self.0.lock().take();
        // The executor can run other I/O inline. Neither its report of a lost
        // write nor its panic belongs to the stream that woke this dial.
        straumr_time::apart(|| straumr_base::wakers::wake_all(task));
    }
}

/// Reject impossible counts before recording a successful poll or advancing
/// a caller's buffer. The connector supplies the stream in all three adapters.
fn checked_count(result: Poll<io::Result<usize>>, offered: usize) -> Poll<io::Result<usize>> {
    match result {
        Poll::Ready(Ok(n)) if n > offered => Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
        other => other,
    }
}

impl OpeningIo for DialIo {
    fn poll_read(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        self.call(|io| checked_count(io.poll_read(cx, chunk), chunk.len()))
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.request_unflushed = true;
        self.call(|io| checked_count(io.poll_write(cx, bytes), bytes.len()))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = self.call(|io| io.poll_flush(cx));
        if matches!(flushed, Poll::Ready(Ok(()))) {
            self.request_unflushed = false;
        }
        flushed
    }

    fn cutoff(&self) -> Option<&Cutoff> {
        Some(&self.deadline)
    }

    fn lost(&mut self) {
        self.failed = true;
    }

    fn cap(&mut self, time: Duration) -> Option<Cutoff> {
        self.deadline = self.deadline.within(time);
        Some(self.deadline.clone())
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
    /// [`crate::ClientHandshake::max_response_head`] or has too many fields.
    Response(ResponseRejected),
    /// The stream broke during the upgrade, or ended.
    Io(HttpError),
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
            | Self::Io(e) => Some(e),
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
            Self::Io(e) => ("Io", e),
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
            Self::Io(_) => f.write_str("the stream broke during the upgrade"),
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
            | Self::Io(e)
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
    .ok_or(crate::UrlError::Connector)
}

#[test]
fn settings_dialer() {
    let d = Dialer::new();
    let defaults = DialOptions::default();
    assert_eq!(d.timeout, Dialer::DEFAULT_TIMEOUT);
    assert_eq!(d.options.keepalive, defaults.keepalive);
    assert_eq!(d.options.attempt_delay, defaults.attempt_delay);
}
