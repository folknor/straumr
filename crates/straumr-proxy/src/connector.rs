//! Takes a target through its routes to an open stream.
use crate::{
    Error, Handshake, Limits, LoginProvider, Proxy, Resolver, Result, Route, Target, TlsPolicy,
    handshake::{Progress, handshake_io_error, poll_drive},
    logins::{Logins, Permit},
    proxy::bare,
    socket::{Driver, Socket, dial, resolve},
    tls::{TlsStream, is_certificate_error},
};
use futures_lite::{AsyncRead, AsyncWrite, future};
use std::{
    collections::HashMap,
    fmt, io,
    net::{SocketAddr, TcpStream},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

// The blocking pool is shared with the rest of the application. Hold the
// permit until lookup actually returns, even if the caller has timed out.
static LOOKUPS: async_lock::Semaphore = async_lock::Semaphore::new(crate::tuning::LOOKUP_CAPACITY);

type Observer = dyn Fn(&Target, &Error) + Send + Sync;
#[derive(Default)]
struct Shared {
    logins: Logins,
    /// Proxies that could not be reached, and when.
    down: Mutex<HashMap<crate::proxy::ProxyAddr, Instant>>,
}

/// Opens connections along the routes a `Resolver` chooses. Clones share what
/// is known about proxies: refused logins and proxies that are down.
///
/// The next route is tried only when a proxy never answered: no connection or
/// not a byte, TLS included. A refusal, a broken reply and a proxy that fails
/// to authenticate itself are final.
#[derive(Clone)]
pub struct ProxyConnector {
    pub(crate) entropy: Arc<dyn straumr_tls::tls::EntropySource>,
    pub(crate) clock: Arc<dyn straumr_http::Clock>,
    resolver: Resolver,
    timeout: Duration,
    keepalive: Option<Duration>,
    limits: Limits,
    down_ttl: Duration,
    socks_addresses: usize,
    login_backoff: Duration,
    proxy_tls: TlsPolicy,
    pub(crate) origin_tls: TlsPolicy,
    provider: Option<Arc<dyn LoginProvider>>,
    observer: Option<Arc<Observer>>,
    shared: Arc<Shared>,
}
impl fmt::Debug for ProxyConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyConnector(..)")
    }
}
impl Default for ProxyConnector {
    fn default() -> Self {
        Self::new(Resolver::default())
    }
}

pub(crate) struct Plan {
    pub end: Instant,
    pub full_budget: bool,
    pub forward: bool,
}
impl Plan {
    fn tunnel(end: Instant) -> Self {
        Self {
            end,
            full_budget: true,
            forward: false,
        }
    }
}
#[cfg_attr(
    not(feature = "http-connector"),
    expect(dead_code, reason = "Only the HTTP integration consumes this state")
)]
pub(crate) struct Forward {
    /// Sent with the request, unless a Digest nonce answers it instead.
    pub auth: Option<http::HeaderValue>,
    pub permit: Option<Permit>,
    pub basic_error: Option<Error>,
    pub digest: Option<(Arc<crate::digest::Session>, crate::Credentials)>,
}
type Opened = (Tunnel, Option<Forward>);

/// How far an attempt came. It outlives the attempt when time runs out.
///
/// It is deliberately not copied onto the returned `Error`: it describes the
/// whole attempt's history (TLS bytes, earlier legs, a remembered SOCKS
/// refusal replacing later silence), and every decision that needs it,
/// falling through to the next route and marking a proxy down, is made here
/// before the error leaves. It cannot answer whether an HTTP request was sent.
#[derive(Default)]
struct AttemptProgress {
    contacted: AtomicBool,
    proxy_ready: AtomicBool,
    /// The proxy sent a byte, in TLS or after it.
    answered: Arc<AtomicBool>,
    /// The first refusal, while other addresses of the origin are tried.
    refusal: Mutex<Option<Error>>,
}

pub(crate) async fn until<T>(
    clock: &dyn straumr_http::Clock,
    end: Instant,
    f: impl Future<Output = Result<T>>,
) -> Result<T> {
    let result = future::or(f, async {
        clock.sleep_until(end).await;
        Err(Error::Timeout)
    })
    .await;
    // An executor that was held up can find both ready.
    if result.is_ok() && clock.now() >= end {
        return Err(Error::Timeout);
    }
    result
}

impl ProxyConnector {
    pub fn new(resolver: Resolver) -> Self {
        Self {
            clock: Arc::clone(resolver.clock()),
            resolver,
            entropy: Arc::new(straumr_tls::rng::OsRng),
            // Let the proxy report its own timeout before the HTTP client does.
            timeout: straumr_http::socket::DEFAULT_CONNECT_TIMEOUT
                .saturating_sub(crate::tuning::CONNECT_MARGIN),
            keepalive: Some(straumr_http::socket::DEFAULT_TCP_KEEPALIVE),
            limits: Limits::default(),
            down_ttl: crate::tuning::DOWN_TTL,
            socks_addresses: crate::tuning::SOCKS_ADDRESSES,
            login_backoff: crate::tuning::LOGIN_BACKOFF,
            proxy_tls: TlsPolicy::default(),
            origin_tls: TlsPolicy::default(),
            provider: None,
            observer: None,
            shared: Arc::default(),
        }
    }
    /// Supplies entropy for tunnel and forwarding Digest authentication.
    pub fn with_entropy(mut self, entropy: Arc<dyn straumr_tls::tls::EntropySource>) -> Self {
        self.entropy = entropy;
        self
    }

    /// Supplies timestamps and deadline wakeups for connection attempts.
    pub fn with_clock(mut self, clock: Arc<dyn straumr_http::Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// For everything from the lookup to the open stream, 9 seconds by
    /// default. Routes share the time remaining under this and the HTTP deadline.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
    /// TCP keepalive, 60 seconds by default. An HTTP client's own setting
    /// takes precedence.
    pub fn with_keepalive(mut self, keepalive: Option<Duration>) -> Self {
        self.keepalive = keepalive;
        self
    }
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }
    /// How an `https://` proxy is authenticated.
    /// How long an unreachable proxy is moved behind other proxies.
    pub fn with_down_ttl(mut self, ttl: Duration) -> Self {
        self.down_ttl = ttl;
        self
    }

    /// Maximum local addresses tried for an origin through SOCKS.
    pub fn with_socks_addresses(mut self, addresses: std::num::NonZeroUsize) -> Self {
        self.socks_addresses = addresses.get();
        self
    }

    /// Maximum wait after password attempts that received no verdict.
    pub fn with_login_backoff(mut self, maximum: Duration) -> Self {
        self.login_backoff = maximum;
        self
    }

    pub fn with_proxy_tls(mut self, policy: TlsPolicy) -> Self {
        self.proxy_tls = policy;
        self
    }
    /// How the origin of an HTTPS request is authenticated.
    pub fn with_origin_tls(mut self, policy: TlsPolicy) -> Self {
        self.origin_tls = policy;
        self
    }
    /// Negotiate and NTLM logins.
    pub fn with_login(mut self, provider: Arc<dyn LoginProvider>) -> Self {
        self.provider = Some(provider);
        self
    }
    /// Called with every error returned from here. Under an HTTP client that
    /// reduces errors to a kind, this is where the reason is.
    pub fn on_failure(
        mut self,
        observer: impl Fn(&Target, &Error) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }
    pub fn resolver(&self) -> &Resolver {
        &self.resolver
    }
    /// Allow refused credentials to be sent again, after the user has dealt
    /// with the problem. Attempts that began earlier cannot undo this.
    pub fn clear_refusals(&self) {
        self.shared.logins.clear();
    }
    /// Fail if the first route for this target needs credentials that its
    /// proxy has refused. Nothing is sent. A later connection looks its route
    /// up again and checks for itself.
    pub async fn check(&self, target: &Target) -> Result<()> {
        match self.lookup(target).await?.first() {
            Some(Route::Proxy(p)) if self.shared.logins.refused(p) => {
                Err(Error::AuthenticationRejected)
            }
            _ => Ok(()),
        }
    }

    /// Open a stream to the target on async-io sockets. It works under any
    /// executor. TLS to the origin is up to the caller.
    pub async fn connect(&self, target: &Target) -> Result<Tunnel> {
        let end = self.clock.now() + self.timeout;
        self.report(
            target,
            self.open(
                target,
                None,
                Driver::Blocking,
                self.keepalive,
                Plan::tunnel(end),
            )
            .await
            .map(|(t, _)| t),
        )
    }
    /// The same on sockets of the tokio runtime this is called in.
    #[cfg(feature = "tokio")]
    pub async fn connect_tokio(&self, target: &Target) -> Result<Tunnel> {
        let end = self.clock.now() + self.timeout;
        self.report(
            target,
            self.open(
                target,
                None,
                Driver::Tokio,
                self.keepalive,
                Plan::tunnel(end),
            )
            .await
            .map(|(t, _)| t),
        )
    }
    /// The same for blocking code. The socket has no timeouts set.
    pub fn connect_blocking(&self, target: &Target) -> Result<BlockingTunnel> {
        let tunnel = future::block_on(self.connect(target))?;
        self.report(target, tunnel.into_blocking().map_err(Error::Io))
    }

    pub(crate) fn report<T>(&self, target: &Target, result: Result<T>) -> Result<T> {
        if let (Err(e), Some(observer)) = (&result, &self.observer) {
            observer(target, e);
        }
        result
    }
    #[cfg(feature = "http-connector")]
    pub(crate) fn deadline(&self) -> Instant {
        self.clock.now() + self.timeout
    }
    async fn lookup(&self, target: &Target) -> Result<Vec<Route>> {
        if !self.resolver.needs_worker() {
            return self.resolver.lookup(target);
        }
        let (resolver, target) = (self.resolver.clone(), target.clone());
        let permit = LOOKUPS.acquire().await;
        blocking::unblock(move || {
            let _permit = permit;
            resolver.lookup(&target)
        })
        .await
    }
    /// `address` replaces the resolved address of the origin. A proxy is
    /// asked for that address then.
    pub(crate) async fn open(
        &self,
        target: &Target,
        address: Option<SocketAddr>,
        reactor: Driver,
        keepalive: Option<Duration>,
        plan: Plan,
    ) -> Result<Opened> {
        let end = plan.end;
        let routes = until(self.clock.as_ref(), end, self.lookup(target)).await?;
        let routes = self.order(routes);
        let asked = match address {
            Some(a) => target.at_address(a)?,
            None => target.clone(),
        };
        let mut left = routes.len();
        let mut last = Error::Timeout;
        for route in routes {
            let now = self.clock.now();
            let share = now
                + end.saturating_duration_since(now)
                    / u32::try_from(left.max(1)).unwrap_or(u32::MAX);
            left -= 1;
            let error = match &route {
                Route::Direct => {
                    let attempt = async {
                        let list = resolve(&bare(&asked.host), asked.port)
                            .await
                            .map_err(Error::OriginDial)?;
                        let socket = dial(list, reactor, keepalive)
                            .await
                            .map_err(Error::OriginDial)?;
                        Ok((Tunnel(Inner::Tcp(socket)), None))
                    };
                    match until(self.clock.as_ref(), share, attempt).await {
                        Ok(tunnel) => return Ok(tunnel),
                        Err(e) => e,
                    }
                }
                Route::Proxy(proxy) => {
                    let seen = AttemptProgress::default();
                    let attempt = async {
                        if plan.forward
                            && matches!(proxy.scheme, crate::Scheme::Http | crate::Scheme::Https)
                            && !self
                                .provider
                                .as_ref()
                                .is_some_and(|provider| provider.wants(proxy))
                            && proxy
                                .headers
                                .iter()
                                .all(|(name, _)| name == http::header::PROXY_AUTHORIZATION)
                        {
                            if proxy.headers.len() > 1 {
                                return Err(Error::Invalid(
                                    crate::InvalidInput::DuplicateProxyAuthorization,
                                ));
                            }
                            let mut digest = None;
                            let mut basic_error = None;
                            let (auth, permit) = match proxy.headers.first() {
                                Some((_, header)) => (Some(header.clone()), None),
                                None => {
                                    let permit = self
                                        .shared
                                        .logins
                                        .admit_with_clock(proxy, &self.clock, self.login_backoff)
                                        .await?;
                                    // Once the proxy has asked for Digest,
                                    // the password is not sent as Basic.
                                    digest = permit
                                        .as_ref()
                                        .and_then(Permit::session)
                                        .zip(proxy.credentials.clone());
                                    let basic = match digest {
                                        Some(_) => None,
                                        None => match proxy.basic_authorization() {
                                            Ok(value) => value,
                                            Err(error) => {
                                                basic_error = Some(error);
                                                None
                                            }
                                        },
                                    };
                                    (basic, permit)
                                }
                            };
                            seen.contacted.store(true, Relaxed);
                            let io = self.reach(proxy, reactor, keepalive, &seen).await?;
                            seen.proxy_ready.store(true, Relaxed);
                            Ok((
                                io,
                                Some(Forward {
                                    auth,
                                    permit,
                                    basic_error,
                                    digest,
                                }),
                            ))
                        } else {
                            self.attempt(proxy, &asked, reactor, keepalive, &seen)
                                .await
                                .map(|io| (io, None))
                        }
                    };
                    let e = match until(self.clock.as_ref(), share, attempt).await {
                        Ok(tunnel) => {
                            self.down().remove(&proxy.address());
                            return Ok(tunnel);
                        }
                        Err(e) => e,
                    };
                    let silent = e.unreachable();
                    if silent
                        && seen.contacted.load(Relaxed)
                        && !seen.proxy_ready.load(Relaxed)
                        && (plan.full_budget || !matches!(e, Error::Timeout))
                    {
                        self.mark_down(proxy);
                        straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyMarkedDown);
                    }
                    if !silent || seen.answered.load(Relaxed) {
                        // A refusal is worth more than the silence after it.
                        let refusal = seen.refusal.into_inner();
                        let error = match refusal.unwrap_or_else(std::sync::PoisonError::into_inner)
                        {
                            Some(refusal) if silent => refusal,
                            _ => e,
                        };
                        straumr_diagnostics::report!(route_failure(true, &error));
                        return Err(error);
                    }
                    e
                }
            };
            straumr_diagnostics::report!(route_failure(matches!(route, Route::Proxy(_)), &error));
            last = error;
        }
        Err(last)
    }
    fn down(&self) -> std::sync::MutexGuard<'_, HashMap<crate::proxy::ProxyAddr, Instant>> {
        let mut down = crate::util::lock(&self.shared.down);
        let now = self.clock.now();
        down.retain(|_, at| now.saturating_duration_since(*at) < self.down_ttl);
        down
    }
    fn mark_down(&self, proxy: &Proxy) {
        let key = proxy.address();
        let mut down = self.down();
        if down.len() >= crate::tuning::DOWN_CAPACITY
            && !down.contains_key(&key)
            && let Some(oldest) = down
                .iter()
                .min_by_key(|(_, at)| *at)
                .map(|(key, _)| key.clone())
        {
            down.remove(&oldest);
        }
        down.insert(key, self.clock.now());
    }

    /// Proxies that are down go last, but never behind a direct route: a
    /// failure must not send later traffic around the proxies.
    fn order(&self, mut routes: Vec<Route>) -> Vec<Route> {
        let down = self.down();
        if !down.is_empty() {
            for proxies in routes.split_mut(|r| *r == Route::Direct) {
                proxies.sort_by_cached_key(
                    |r| matches!(r, Route::Proxy(p) if down.contains_key(&p.address())),
                );
            }
        }
        routes
    }

    async fn attempt(
        &self,
        proxy: &Proxy,
        target: &Target,
        reactor: Driver,
        keepalive: Option<Duration>,
        seen: &AttemptProgress,
    ) -> Result<Tunnel> {
        let targets = if proxy.scheme.resolves_locally() && target.ip().is_none() {
            let v4 = proxy.scheme == crate::Scheme::Socks4;
            let list: Vec<_> = resolve(&bare(&target.host), target.port)
                .await
                .map_err(Error::OriginDial)?
                .into_iter()
                .filter(|a| a.is_ipv4() || !v4)
                .take(self.socks_addresses)
                .map(|a| target.at_address(a))
                .collect::<Result<_>>()?;
            if list.is_empty() {
                return Err(Error::Unsupported(
                    crate::UnsupportedFeature::Ipv6ThroughSocks4,
                ));
            }
            list
        } else {
            vec![target.clone()]
        };
        let mut permit = self
            .shared
            .logins
            .admit_with_clock(proxy, &self.clock, self.login_backoff)
            .await?;
        let mut left = targets.len();
        for target in &targets {
            left -= 1;
            let mut handshake =
                Handshake::with(proxy, target, self.limits.clone(), self.provider.clone())?
                    .with_entropy(Arc::clone(&self.entropy));
            if let Some(session) = permit.as_ref().and_then(Permit::session) {
                handshake.resume(session)?;
            }
            let result = loop {
                seen.contacted.store(true, Relaxed);
                let mut tunnel = self.reach(proxy, reactor, keepalive, seen).await?;
                seen.proxy_ready.store(true, Relaxed);
                match negotiate(&mut tunnel, &mut handshake, seen, &mut permit).await {
                    Ok(true) => break Ok(tunnel),
                    Ok(false) => handshake.reconnected(),
                    Err(e) => break Err(e),
                }
            };
            if let Some(permit) = &permit {
                if let Some(session) = handshake.session() {
                    permit.keep(session);
                }
                permit.record(handshake.verdict());
            }
            match result {
                // Network or host unreachable, refused, or expired. Version 4
                // has one code for everything, which says too little.
                Err(Error::Socks(code @ 3..=6)) if left > 0 => {
                    let mut refusal = seen
                        .refusal
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    refusal.get_or_insert(Error::Socks(code));
                }
                result => return result,
            }
        }
        Err(Error::Invalid(crate::InvalidInput::TargetHost))
    }
    /// A stream to the proxy itself.
    async fn reach(
        &self,
        proxy: &Proxy,
        reactor: Driver,
        keepalive: Option<Duration>,
        seen: &AttemptProgress,
    ) -> Result<Tunnel> {
        let host = bare(&proxy.host);
        let list = resolve(&host, proxy.port).await.map_err(Error::ProxyDial)?;
        let socket = dial(list, reactor, keepalive)
            .await
            .map_err(Error::ProxyDial)?;
        if proxy.scheme != crate::Scheme::Https {
            return Ok(Tunnel(Inner::Tcp(socket)));
        }
        let offer: &[&[u8]] = &[straumr_tls::ALPN_HTTP_11];
        let socket = Heard {
            socket,
            heard: std::sync::Arc::<_>::clone(&seen.answered),
        };
        let tls = self.proxy_tls.connect(socket, &host, offer);
        match tls.await {
            Ok(tls) => Ok(Tunnel(Inner::Tls(Box::new(tls)))),
            Err(source) => Err(Error::ProxyTls {
                certificate: is_certificate_error(&source),
                source,
            }),
        }
    }
}

/// Run a handshake. False asks for a new connection.
async fn negotiate(
    io: &mut Tunnel,
    handshake: &mut Handshake,
    seen: &AttemptProgress,
    permit: &mut Option<Permit>,
) -> Result<bool> {
    let mut flushed = true;
    let progress = std::future::poll_fn(|cx| {
        let io = std::cell::RefCell::new((&mut *io, cx));
        let permit = std::cell::RefCell::new(&mut *permit);
        poll_drive(
            handshake,
            &mut flushed,
            |bytes, secret| {
                if secret && let Some(permit) = permit.borrow_mut().as_mut() {
                    permit.sending()?;
                }
                let (io, cx) = &mut *io.borrow_mut();
                Pin::new(&mut **io)
                    .poll_write(cx, bytes)
                    .map_err(handshake_io_error)
            },
            || {
                let (io, cx) = &mut *io.borrow_mut();
                Pin::new(&mut **io).poll_flush(cx)
            },
            |buf| {
                let (io, cx) = &mut *io.borrow_mut();
                Pin::new(&mut **io).poll_read(cx, buf)
            },
            |settled| {
                seen.answered.store(true, Relaxed);
                if settled && let Some(permit) = permit.borrow_mut().as_mut() {
                    permit.answered();
                }
            },
        )
    })
    .await?;
    Ok(matches!(progress, Progress::Open))
}

/// The socket to a proxy under TLS. It notes the first byte the proxy
/// sends, handshake included, since only a proxy that never answered lets
/// the next route be tried.
struct Heard {
    socket: Socket,
    heard: Arc<AtomicBool>,
}
impl AsyncRead for Heard {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = std::task::ready!(Pin::new(&mut this.socket).poll_read(cx, buf))?;
        if n > 0 {
            this.heard.store(true, Relaxed);
        }
        Poll::Ready(Ok(n))
    }
}
impl AsyncWrite for Heard {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_close(cx)
    }
}

enum Inner {
    Tcp(Socket),
    Tls(Box<TlsStream<Heard>>),
}
/// An open stream to a target, direct or through a proxy. It implements the
/// futures-io traits, and those of tokio with the `tokio` feature.
pub struct Tunnel(Inner);
impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tunnel(..)")
    }
}
impl Tunnel {
    /// Hand an idle stream to blocking code.
    pub fn into_blocking(self) -> io::Result<BlockingTunnel> {
        Ok(BlockingTunnel(match self.0 {
            Inner::Tcp(socket) => Blocking::Tcp(socket.into_std()?),
            Inner::Tls(tls) => {
                let (socket, conn, rest) = tls.into_parts()?;
                Blocking::Tls {
                    stream: Box::new(straumr_tls::TlsStream::new(
                        socket.socket.into_std()?,
                        conn,
                    )?),
                    rest: io::Cursor::new(rest),
                }
            }
        }))
    }
}
impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().0 {
            Inner::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Inner::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().0 {
            Inner::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Inner::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            Inner::Tcp(s) => Pin::new(s).poll_flush(cx),
            Inner::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            Inner::Tcp(s) => Pin::new(s).poll_close(cx),
            Inner::Tls(s) => Pin::new(s).poll_close(cx),
        }
    }
}
#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = std::task::ready!(AsyncRead::poll_read(self, cx, buf.initialize_unfilled()))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}
#[cfg(feature = "tokio")]
impl tokio::io::AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_close(self, cx)
    }
}

enum Blocking {
    Tcp(TcpStream),
    Tls {
        stream: Box<straumr_tls::TlsStream<TcpStream>>,
        /// Tunnel bytes that were decrypted along with the proxy's reply.
        rest: io::Cursor<Vec<u8>>,
    },
}
/// A `Tunnel` for blocking code.
pub struct BlockingTunnel(Blocking);
impl fmt::Debug for BlockingTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlockingTunnel(..)")
    }
}
impl BlockingTunnel {
    /// The TCP socket below any TLS, for setting timeouts. Reading from or
    /// writing to it would corrupt a TLS session.
    pub fn socket(&mut self) -> &TcpStream {
        match &mut self.0 {
            Blocking::Tcp(s) => s,
            Blocking::Tls { stream, .. } => stream.get_mut(),
        }
    }
    /// The plain socket, unless TLS to the proxy wraps it.
    pub fn into_tcp(self) -> std::result::Result<TcpStream, Self> {
        match self.0 {
            Blocking::Tcp(s) => Ok(s),
            tls => Err(Self(tls)),
        }
    }
}
impl io::Read for BlockingTunnel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.0 {
            Blocking::Tcp(s) => s.read(buf),
            Blocking::Tls { stream, rest } => match rest.read(buf)? {
                0 => stream.read(buf),
                n => Ok(n),
            },
        }
    }
}
impl io::Write for BlockingTunnel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.0 {
            Blocking::Tcp(s) => s.write(buf),
            Blocking::Tls { stream, .. } => stream.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.0 {
            Blocking::Tcp(s) => s.flush(),
            Blocking::Tls { stream, .. } => stream.flush(),
        }
    }
}

fn route_failure(proxied: bool, error: &Error) -> straumr_diagnostics::Event {
    use straumr_diagnostics::{Event, ProxyRouteFailure as Cause};
    let cause = match error {
        Error::OriginDial(error) => Cause::OriginUnreachable(error.kind()),
        Error::ProxyDial(error) => Cause::ProxyUnreachable(error.kind()),
        Error::Io(error) => Cause::Io(error.kind()),
        Error::Timeout => Cause::Timeout,
        Error::OriginTls(_) => Cause::OriginTls,
        Error::ProxyTls { certificate, .. } => Cause::ProxyTls {
            certificate: *certificate,
        },
        Error::AuthenticationRequired | Error::AuthenticationRejected => Cause::Authentication,
        Error::Refused { status } => Cause::HttpRefusal(*status),
        Error::Socks(code) => Cause::SocksRefusal(*code),
        Error::Closed => Cause::Closed,
        Error::Protocol(_) => Cause::Protocol,
        Error::Invalid(_) => Cause::Invalid,
        Error::Unsupported(_) => Cause::Unsupported,
        Error::LoginCapacity => Cause::LoginCapacity,
        Error::Entropy(_) => Cause::Entropy,
        Error::Misuse(_) | Error::Internal(_) => Cause::Misuse,
        Error::InvalidEnvironment(_)
        | Error::InvalidSystemSettings(_)
        | Error::SettingsProgram { .. }
        | Error::KdeSettings(_)
        | Error::SystemRead(_)
        | Error::WinHttpSettings(_)
        | Error::Script(_)
        | Error::NativePac(_)
        | Error::PacLookup { .. }
        | Error::MissingEngine => Cause::Lookup,
    };
    Event::ProxyRouteFailed { proxied, cause }
}
