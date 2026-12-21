//! Takes a target through its routes to an open stream.
use crate::{
    Error, Handshake, Limits, LoginProvider, Proxy, Resolver, Result, Route, Target, TlsPolicy,
    down::DownList,
    drive::{Progress, handshake_io_error, poll_drive},
    forward::{Forward, Mode},
    host::bare,
    logins::{Logins, Permit},
    socket::{Driver, Socket, Wait, Waits, dial, resolve},
    tls::{TlsStream, certificate_rejection},
};
use futures_lite::{AsyncRead, AsyncWrite, future};
use std::{
    fmt, io,
    net::{SocketAddr, TcpStream},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use straumr_http::Deadline;

// The blocking pool is shared with the rest of the application. Hold the
// permit until lookup actually returns, even if the caller has timed out.
static LOOKUPS: async_lock::Semaphore = async_lock::Semaphore::new(crate::tuning::LOOKUP_CAPACITY);

type Observer = dyn Fn(&Target, &Error) + Send + Sync;
#[derive(Default)]
struct Shared {
    logins: Logins,
    /// Proxies that could not be reached, and when.
    down: DownList,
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Budget {
    Full,
    /// The HTTP request imposed an earlier deadline.
    Shared,
}

#[derive(Clone, Copy)]
pub(crate) struct Plan {
    pub end: Deadline,
    pub budget: Budget,
    pub mode: Mode,
}

impl Plan {
    fn tunnel(end: Deadline) -> Self {
        Self {
            end,
            budget: Budget::Full,
            mode: Mode::Tunnel,
        }
    }

    fn share(self, now: Instant, remaining: usize) -> Self {
        let count = u32::try_from(remaining).unwrap_or(u32::MAX);
        Self {
            end: self.end.share(now, count),
            ..self
        }
    }
}

enum Failure {
    Retry(Error),
    Final(Error),
}

type Opened = (Tunnel, Option<Forward>);

/// Progress survives cancellation, reconnects and retries of SOCKS addresses.
/// TLS can send a byte before the proxy stream is ready. That forbids
/// fallback even when a failed TLS handshake still marks the proxy down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Reach {
    NotStarted,
    Dialing,
    TlsAnswered,
    ProxyReady,
    Answered,
}

#[derive(Default)]
struct ProgressMark(AtomicU8);

impl ProgressMark {
    fn advance(&self, next: Reach) {
        self.0.fetch_max(next as u8, Relaxed);
    }
    fn get(&self) -> Reach {
        match self.0.load(Relaxed) {
            0 => Reach::NotStarted,
            1 => Reach::Dialing,
            2 => Reach::TlsAnswered,
            3 => Reach::ProxyReady,
            4 => Reach::Answered,
            _ => unreachable!("only Reach discriminants are stored"),
        }
    }
}

/// What an attempt is waiting on right now. Unlike `Reach`, this goes back
/// and forth: a reconnect prepares its TLS session again after an answer.
/// A deadline that ends a wait on this side (a login permit, a login
/// provider, loading the TLS roots) says nothing about whether the proxy
/// can be reached, so it never lets the next route be tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Local,
    Network,
}

#[derive(Default)]
struct PhaseMark(std::sync::atomic::AtomicBool);

impl PhaseMark {
    fn set(&self, phase: Phase) {
        self.0.store(phase == Phase::Network, Relaxed);
    }
    fn get(&self) -> Phase {
        if self.0.load(Relaxed) {
            Phase::Network
        } else {
            Phase::Local
        }
    }
    /// Has a lookup or a dial keep this mark while it runs.
    fn waits(self: &Arc<Self>) -> Waits {
        let mark = Arc::clone(self);
        Waits::new(move |wait| {
            mark.set(match wait {
                Wait::Local => Phase::Local,
                Wait::Network => Phase::Network,
            });
        })
    }
}

#[derive(Default)]
struct AttemptProgress {
    reach: Arc<ProgressMark>,
    phase: Arc<PhaseMark>,
    /// The first refusal, while other addresses of the origin are tried.
    refusal: Option<Error>,
}

impl Error {
    /// `phase` is what the attempt was waiting on when it failed. It counts
    /// only for a timeout: every other error names its own cause.
    fn local_timeout(&self, phase: Phase) -> bool {
        matches!(self, Error::Timeout) && phase == Phase::Local
    }

    fn marks_down(&self, reach: Reach, budget: Budget, phase: Phase) -> bool {
        self.unreachable()
            && !matches!(self, Error::ProxyNoRoute(_))
            && !self.local_timeout(phase)
            && matches!(reach, Reach::Dialing | Reach::TlsAnswered)
            && (budget != Budget::Shared || !matches!(self, Error::Timeout))
    }

    fn fallback(self, reach: Reach, refusal: Option<Error>, phase: Phase) -> Failure {
        if !self.unreachable() {
            Failure::Final(self)
        } else if let Some(refusal) = refusal {
            // A refusal is worth more than the silence after it.
            Failure::Final(refusal)
        } else if self.local_timeout(phase) || matches!(reach, Reach::TlsAnswered | Reach::Answered)
        {
            Failure::Final(self)
        } else {
            Failure::Retry(self)
        }
    }
}

pub(crate) async fn until<T>(
    clock: &dyn straumr_http::Clock,
    end: Deadline,
    f: impl Future<Output = Result<T>>,
) -> Result<T> {
    let result = future::or(f, async {
        clock.wait_until(end).await;
        Err(Error::Timeout)
    })
    .await;
    // An executor that was held up can find both ready.
    if result.is_ok() && end.passed(clock.now()) {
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
    /// `Duration::MAX` turns it off. If nothing else limits the attempt either,
    /// a route that never answers and never fails is waited for without end,
    /// and the routes after it are not tried.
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

    /// How an `https://` proxy is authenticated.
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
        let end = self.deadline();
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
        let end = self.deadline();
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
    pub(crate) fn deadline(&self) -> Deadline {
        Deadline::after(self.clock.now(), self.timeout)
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
        let mut routes = until(self.clock.as_ref(), plan.end, self.lookup(target)).await?;
        self.shared
            .down
            .order(&mut routes, self.clock.now(), self.down_ttl);
        let asked = match address {
            Some(a) => target.at_address(a)?,
            None => target.clone(),
        };
        let mut last = Error::Timeout;
        for (index, route) in routes.iter().enumerate() {
            let share = plan.share(self.clock.now(), routes.len() - index);
            let failure = match self.attempt(route, &asked, reactor, keepalive, share).await {
                Ok(opened) => return Ok(opened),
                Err(failure) => failure,
            };
            let error = match &failure {
                Failure::Retry(e) | Failure::Final(e) => e,
            };
            straumr_diagnostics::report!(route_failure(matches!(route, Route::Proxy(_)), error));
            match failure {
                Failure::Final(error) => return Err(error),
                Failure::Retry(error) => last = error,
            }
        }
        Err(last)
    }

    async fn attempt(
        &self,
        route: &Route,
        target: &Target,
        reactor: Driver,
        keepalive: Option<Duration>,
        plan: Plan,
    ) -> std::result::Result<Opened, Failure> {
        let mut seen = AttemptProgress::default();
        let current = Arc::clone(&seen.phase);
        let Route::Proxy(proxy) = route else {
            let work = async {
                let waits = current.waits();
                let list = resolve(&target.host(), target.port, &waits)
                    .await
                    .map_err(Error::origin_dial)?;
                let socket = dial(list, reactor, keepalive, &waits)
                    .await
                    .map_err(Error::origin_dial)?;
                Ok((Tunnel(Inner::Tcp(socket)), None))
            };
            return self
                .timed(plan.end, &current, work)
                .await
                .map_err(|(error, phase)| error.fallback(Reach::Dialing, None, phase));
        };

        let work = self.via_proxy(proxy, target, reactor, keepalive, plan.mode, &mut seen);
        match self.timed(plan.end, &current, work).await {
            Ok(opened) => {
                self.shared.down.recovered(proxy);
                Ok(opened)
            }
            Err((error, phase)) => {
                let reach = seen.reach.get();
                if error.marks_down(reach, plan.budget, phase) {
                    self.shared.down.mark(proxy, self.clock.now());
                    straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyMarkedDown);
                }
                Err(error.fallback(reach, seen.refusal, phase))
            }
        }
    }

    /// Run one route's attempt until `end`. A failure comes with what the
    /// attempt was waiting on, noted as it happens: by the time the race
    /// returns, the mark may have moved on.
    async fn timed<T>(
        &self,
        end: Deadline,
        mark: &PhaseMark,
        work: impl Future<Output = Result<T>>,
    ) -> std::result::Result<T, (Error, Phase)> {
        let result = future::or(
            async { work.await.map_err(|error| (error, mark.get())) },
            async {
                self.clock.wait_until(end).await;
                Err((Error::Timeout, mark.get()))
            },
        )
        .await;
        match result {
            // An executor that was held up can find both ready. The work was
            // done, so the timeout is no evidence about the peer.
            Ok(_) if end.passed(self.clock.now()) => Err((Error::Timeout, Phase::Local)),
            result => result,
        }
    }

    pub(crate) async fn admit(&self, proxy: &Proxy) -> Result<Option<Permit>> {
        self.shared
            .logins
            .admit_with_clock(proxy, &self.clock, self.login_backoff)
            .await
    }

    async fn via_proxy(
        &self,
        proxy: &Proxy,
        target: &Target,
        reactor: Driver,
        keepalive: Option<Duration>,
        mode: Mode,
        seen: &mut AttemptProgress,
    ) -> Result<Opened> {
        let provider = crate::auth::provider_for(proxy, self.provider.clone());
        if let Some(forward) = mode.prepare(self, proxy, provider.as_deref()).await? {
            let io = self.reach(proxy, reactor, keepalive, seen).await?;
            return Ok((io, Some(forward)));
        }
        let targets = if proxy.scheme.resolves_locally() && target.ip().is_none() {
            let v4 = proxy.scheme == crate::Scheme::Socks4;
            let list = resolve(&bare(&target.host), target.port, &seen.phase.waits()).await;
            seen.phase.set(Phase::Local);
            let list: Vec<_> = list
                .map_err(Error::origin_dial)?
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
        let mut permit = self.admit(proxy).await?;
        let mut left = targets.len();
        for target in &targets {
            left -= 1;
            let mut handshake = Handshake::selected(
                proxy,
                target,
                self.limits,
                provider.clone(),
                Arc::clone(&self.entropy),
                permit.as_ref().and_then(Permit::session),
            )?;
            let result = loop {
                let mut tunnel = self.reach(proxy, reactor, keepalive, seen).await?;
                match negotiate(&mut tunnel, &mut handshake, seen, &mut permit).await {
                    Ok(Progress::Open) => break Ok(tunnel),
                    Ok(Progress::Reconnect) => handshake.reconnected(),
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
                    seen.refusal.get_or_insert(Error::Socks(code));
                }
                result => return result.map(|io| (io, None)),
            }
        }
        Err(Error::Invalid(crate::InvalidInput::TargetHost))
    }
    /// A stream to the proxy itself. The phase is left at `Network`: what
    /// follows is waiting on the proxy.
    async fn reach(
        &self,
        proxy: &Proxy,
        reactor: Driver,
        keepalive: Option<Duration>,
        seen: &AttemptProgress,
    ) -> Result<Tunnel> {
        let host = bare(&proxy.host);
        let offer: &[&[u8]] = &[straumr_tls::ALPN_HTTP_11];
        // Built before the proxy is dialled, so a TLS setting that cannot be
        // used (roots that fail to load, a failing factory) reaches nobody
        // and is final.
        seen.phase.set(Phase::Local);
        let session = if proxy.scheme == crate::Scheme::Https {
            let session = self.proxy_tls.client(&host, offer).await;
            Some(session.map_err(Error::ProxyTlsSetup)?)
        } else {
            None
        };
        seen.reach.advance(Reach::Dialing);
        let waits = seen.phase.waits();
        let list = resolve(&host, proxy.port, &waits)
            .await
            .map_err(Error::proxy_dial)?;
        let socket = dial(list, reactor, keepalive, &waits)
            .await
            .map_err(Error::proxy_dial)?;
        // A dial that won after a local failure left the mark at `Local`.
        seen.phase.set(Phase::Network);
        let Some(session) = session else {
            seen.reach.advance(Reach::ProxyReady);
            return Ok(Tunnel(Inner::Tcp(socket)));
        };
        let socket = Heard {
            socket,
            first_byte: Some(Arc::clone(&seen.reach)),
            handshake: Some(Arc::clone(&seen.phase)),
        };
        match TlsPolicy::handshake(socket, session, offer).await {
            Ok(mut tls) => {
                tls.get_mut().handshake = None;
                seen.phase.set(Phase::Network);
                seen.reach.advance(Reach::Answered);
                Ok(Tunnel(Inner::Tls(Box::new(tls))))
            }
            Err(source) => Err(Error::ProxyTls {
                fault: fault(&source),
                source,
            }),
        }
    }
}

/// Drive this leg until the tunnel opens or the proxy asks for a fresh connection.
async fn negotiate(
    io: &mut Tunnel,
    handshake: &mut Handshake,
    seen: &AttemptProgress,
    permit: &mut Option<Permit>,
) -> Result<Progress> {
    let mut flushed = true;
    std::future::poll_fn(|cx| {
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
                seen.reach.advance(Reach::Answered);
                if settled && let Some(permit) = permit.borrow_mut().as_mut() {
                    permit.answered();
                }
            },
        )
    })
    .await
}

/// An error the proxy socket returned during the TLS handshake. Display and
/// source are the socket's own.
#[derive(Debug)]
struct Wire(io::Error);
impl fmt::Display for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Wire {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Where a failed proxy handshake failed. The transport is named only on
/// evidence: an error `Heard` marked as the socket's, or the TLS driver's
/// `Truncated`, which it makes from nothing but a socket read of zero bytes.
fn fault(e: &io::Error) -> crate::ProxyTlsFault {
    use crate::ProxyTlsFault;
    if certificate_rejection(e).is_some() {
        return ProxyTlsFault::Certificate;
    }
    let payload = e.get_ref();
    let truncated = payload
        .and_then(|p| p.downcast_ref::<straumr_tls::tls::Error>())
        .is_some_and(|tls| *tls == straumr_tls::tls::Error::Truncated);
    if truncated || payload.is_some_and(<dyn std::error::Error + Send + Sync>::is::<Wire>) {
        ProxyTlsFault::Transport
    } else {
        ProxyTlsFault::Handshake
    }
}

/// The socket to a proxy under TLS. It notes the first byte the proxy
/// sends, handshake included, since only a proxy that never answered lets
/// the next route be tried.
///
/// During the handshake it also tells the connector what the handshake is
/// waiting on, and marks every failure the socket itself returns as
/// [`Wire`], so that a TLS error can be traced to the transport rather than
/// guessed from its kind. The driver does work of its own that can fail
/// before any byte arrives (a worker thread, the engine), and only the
/// transport's failures may fall through to the next route.
struct Heard {
    socket: Socket,
    first_byte: Option<Arc<ProgressMark>>,
    /// Set until the handshake ends.
    handshake: Option<Arc<PhaseMark>>,
}
impl Heard {
    fn observe<T>(&self, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        let Some(phase) = &self.handshake else {
            return poll;
        };
        match poll {
            Poll::Pending => {
                phase.set(Phase::Network);
                Poll::Pending
            }
            Poll::Ready(result) => {
                phase.set(Phase::Local);
                Poll::Ready(result.map_err(|e| {
                    if e.kind() == io::ErrorKind::Interrupted {
                        e
                    } else {
                        io::Error::new(e.kind(), Wire(e))
                    }
                }))
            }
        }
    }
}
impl AsyncRead for Heard {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let read = Pin::new(&mut this.socket).poll_read(cx, buf);
        let n = std::task::ready!(this.observe(read))?;
        if n > 0
            && let Some(progress) = this.first_byte.take()
        {
            progress.advance(Reach::TlsAnswered);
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
        let this = self.get_mut();
        let written = match Pin::new(&mut this.socket).poll_write(cx, buf) {
            // A transport that takes nothing has failed. Said here, the
            // error carries the mark the driver's own WriteZero would not.
            Poll::Ready(Ok(0)) if !buf.is_empty() && this.handshake.is_some() => {
                Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
            }
            written => written,
        };
        this.observe(written)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = Pin::new(&mut this.socket).poll_flush(cx);
        this.observe(flushed)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let closed = Pin::new(&mut this.socket).poll_close(cx);
        this.observe(closed)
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
        Error::ProxyDial(error) | Error::ProxyNoRoute(error) => {
            Cause::ProxyUnreachable(error.kind())
        }
        Error::LocalSocket(error) => Cause::LocalSocket(error.kind()),
        Error::Io(error) => Cause::Io(error.kind()),
        Error::Timeout => Cause::Timeout,
        Error::OriginTls(_) => Cause::OriginTls,
        Error::ProxyTls { fault, .. } => Cause::ProxyTls {
            certificate: *fault == crate::ProxyTlsFault::Certificate,
        },
        Error::ProxyTlsSetup(_) => Cause::Invalid,
        Error::AuthenticationRequired | Error::AuthenticationRejected => Cause::Authentication,
        Error::Refused { status } => Cause::HttpRefusal(status.as_u16()),
        Error::Socks(code) => Cause::SocksRefusal(*code),
        Error::Closed => Cause::Closed,
        Error::Protocol(_) => Cause::Protocol,
        Error::Invalid(_) | Error::InvalidConnect(_) | Error::InvalidLimit(_) => Cause::Invalid,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_and_down_marking_have_distinct_thresholds() {
        use Reach::*;
        let net = Phase::Network;
        for (reach, retry, down) in [
            (NotStarted, true, false),
            (Dialing, true, true),
            (TlsAnswered, false, true),
            (ProxyReady, true, false),
            (Answered, false, false),
        ] {
            assert_eq!(
                matches!(Error::Timeout.fallback(reach, None, net), Failure::Retry(_)),
                retry
            );
            assert_eq!(Error::Timeout.marks_down(reach, Budget::Full, net), down);
            assert!(!Error::Timeout.marks_down(reach, Budget::Shared, net));
            assert_eq!(Error::Closed.marks_down(reach, Budget::Shared, net), down);
            assert!(!Error::AuthenticationRejected.marks_down(reach, Budget::Full, net));
            assert!(matches!(
                Error::AuthenticationRejected.fallback(reach, None, net),
                Failure::Final(Error::AuthenticationRejected)
            ));
        }
    }

    /// A deadline that ended a wait on this side is final and leaves the
    /// proxy's health alone, at every stage, while a refusal heard earlier
    /// still wins. The phase is the timeout's only: an error that names its
    /// own cause is judged by it.
    #[test]
    fn a_local_wait_that_times_out_is_final() {
        use Reach::*;
        let local = Phase::Local;
        for reach in [NotStarted, Dialing, TlsAnswered, ProxyReady, Answered] {
            assert!(matches!(
                Error::Timeout.fallback(reach, None, local),
                Failure::Final(Error::Timeout)
            ));
            assert!(matches!(
                Error::Timeout.fallback(reach, Some(Error::Socks(3)), local),
                Failure::Final(Error::Socks(3))
            ));
            for budget in [Budget::Full, Budget::Shared] {
                assert!(!Error::Timeout.marks_down(reach, budget, local));
            }
            assert_eq!(
                Error::Closed.marks_down(reach, Budget::Full, local),
                Error::Closed.marks_down(reach, Budget::Full, Phase::Network)
            );
        }
        assert!(matches!(
            Error::Closed.fallback(Dialing, None, local),
            Failure::Retry(Error::Closed)
        ));
    }

    /// A failure to dial on this side is final, on a direct route too. A
    /// proxy this host has no route to is passed over, not marked down, and
    /// what an earlier connection to it heard still counts.
    #[test]
    fn dial_failures_route_by_whose_they_are() {
        use straumr_http::socket::DialError;
        let net = Phase::Network;
        let io = || io::Error::from(io::ErrorKind::Other);
        for (dialled, retry, down) in [
            (DialError::Local as fn(_) -> _, false, false),
            (DialError::NoRoute, true, false),
            (DialError::Unreachable, true, true),
        ] {
            let error = || Error::proxy_dial(dialled(io()));
            assert_eq!(error().marks_down(Reach::Dialing, Budget::Full, net), down);
            for (error, reach, expected) in [
                (error(), Reach::Dialing, retry),
                (error(), Reach::Answered, false),
                (Error::origin_dial(dialled(io())), Reach::Dialing, retry),
            ] {
                let routed = error.fallback(reach, None, net);
                assert_eq!(matches!(routed, Failure::Retry(_)), expected);
            }
        }
        assert!(matches!(
            Error::ProxyNoRoute(io()).fallback(Reach::Dialing, Some(Error::Socks(3)), net),
            Failure::Final(Error::Socks(3))
        ));
    }

    /// Only the transport's failures lets the next route be tried: a setting
    /// that cannot be used, a certificate, and a handshake that went wrong on
    /// either side are final, and only the transport marks the proxy down.
    #[test]
    fn proxy_tls_faults_route_by_where_they_came_from() {
        use crate::ProxyTlsFault::*;
        let net = Phase::Network;
        let broken = || io::Error::from(io::ErrorKind::ConnectionReset);
        let tls = |fault| Error::ProxyTls {
            source: broken(),
            fault,
        };
        for (error, retry) in [
            (tls(Transport), true),
            (tls(Certificate), false),
            (tls(Handshake), false),
            (Error::ProxyTlsSetup(broken()), false),
        ] {
            assert_eq!(error.marks_down(Reach::Dialing, Budget::Full, net), retry);
            let routed = error.fallback(Reach::Dialing, None, net);
            assert_eq!(matches!(routed, Failure::Retry(_)), retry);
        }
    }

    /// The evidence `fault` reads: the socket's own errors under `Heard`'s
    /// mark, and the driver's `Truncated`; a TLS error without either, even
    /// of a transport kind, is the handshake's.
    #[test]
    fn transport_faults_need_evidence() {
        use crate::ProxyTlsFault::*;
        use io::ErrorKind::*;
        let wire = |kind: io::ErrorKind| io::Error::new(kind, Wire(kind.into()));
        let truncated = io::Error::new(UnexpectedEof, straumr_tls::tls::Error::Truncated);
        let bad = io::Error::new(InvalidData, straumr_tls::tls::Error::QuietLimit);
        for (error, expected) in [
            (wire(ConnectionReset), Transport),
            (wire(WriteZero), Transport),
            (truncated, Transport),
            (io::Error::from(ConnectionReset), Handshake),
            (io::Error::other("failed to spawn a thread"), Handshake),
            (bad, Handshake),
        ] {
            assert_eq!(fault(&error), expected, "{error:?}");
        }
    }

    #[test]
    fn reconnect_cannot_erase_an_answer() {
        let progress = ProgressMark::default();
        assert_eq!(progress.get(), Reach::NotStarted);
        for state in [Reach::Dialing, Reach::TlsAnswered, Reach::Answered] {
            progress.advance(state);
            assert_eq!(progress.get(), state);
        }
        progress.advance(Reach::Dialing);
        progress.advance(Reach::ProxyReady);
        assert_eq!(progress.get(), Reach::Answered);
        assert!(matches!(
            Error::Timeout.fallback(progress.get(), Some(Error::Socks(3)), Phase::Network),
            Failure::Final(Error::Socks(3))
        ));
        assert!(matches!(
            Error::Socks(5).fallback(progress.get(), Some(Error::Socks(3)), Phase::Network),
            Failure::Final(Error::Socks(5))
        ));
    }
}
