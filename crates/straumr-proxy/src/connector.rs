//! Takes a target through its routes to an open stream.
use crate::{
    DialTarget, Error, Handshake, Limits, LoginProvider, Proxy, Resolver, Result, Route, Target,
    TlsPolicy,
    down::DownList,
    drive::{Progress, handshake_io_error, poll_drive},
    forward::{Forward, Mode},
    host::bare,
    logins::{Logins, Permit},
    socket::{DialError, Driver, Socket, Wait, Waits, dial, resolve},
    tls::TlsStream,
};
use futures_lite::{AsyncRead, AsyncWrite, future};
use std::{
    fmt, io,
    net::{SocketAddr, TcpStream},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};
use straumr_http::{Clock, Cutoff};

type Observer = dyn Fn(&Target, &Error) + Send + Sync;
/// Both lists keep the one clock they were made with. An attempt can be on
/// any other, which nobody else could compare with.
struct Shared {
    logins: Logins,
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
    /// Of the connections opened here. An HTTP client brings its own.
    clock: Option<Arc<dyn Clock>>,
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

pub(crate) struct Plan {
    pub end: Cutoff,
    pub budget: Budget,
    pub mode: Mode,
}

impl Plan {
    fn share(&self, remaining: usize) -> Self {
        let count = u32::try_from(remaining).unwrap_or(u32::MAX);
        Self {
            end: self.end.share(count),
            ..*self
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

/// What an attempt was waiting on when its time ran out. Unlike `Reach`, this
/// goes back and forth: a reconnect prepares its TLS session again after an
/// answer. A deadline that ends a wait on this side (a login permit, a login
/// provider, loading the TLS roots) says nothing about whether the proxy
/// can be reached, so it never lets the next route be tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Local,
    /// Addresses of the peer, of which some were never tried. The next route
    /// can be tried, but one of the others might have answered.
    PartialDial,
    Network,
}

/// One route's share of the time, and what the attempt is waiting on. An
/// executor that was held up polls the attempt once more after the time is
/// up. That poll may see how the operation in flight ended, but it must not
/// start another one, and whatever begins that late is no evidence about the
/// peer: only a wait on the network that began in time is.
struct Attempt {
    end: Cutoff,
    waiting: AtomicU8,
}

impl Attempt {
    const LOCAL: u8 = 0;
    const NETWORK: u8 = 1;
    /// Something began after the time was up. It stays that way.
    const LATE: u8 = 2;
    /// The network, in a dial that has not tried every address.
    const PARTIAL: u8 = 3;

    fn new(end: Cutoff) -> Self {
        Self {
            end,
            waiting: AtomicU8::new(Self::LOCAL),
        }
    }
    /// A DNS worker checks the same cutoff when it leaves the queue. The
    /// worker's current runtime need not be the one that began the attempt.
    fn expired(&self) -> bool {
        self.end.expired()
    }
    /// Asked before each operation of the attempt.
    fn start(&self) -> Result<()> {
        self.admit(Self::LOCAL)
    }
    /// Asked before the first byte of each message to the proxy.
    fn start_message(&self) -> Result<()> {
        self.admit(Self::NETWORK)
    }
    fn admit(&self, waiting: u8) -> Result<()> {
        if self.expired() {
            self.waiting.store(Self::LATE, Relaxed);
            return Err(Error::Timeout);
        }
        self.waiting.store(waiting, Relaxed);
        Ok(())
    }
    /// Asked before more of a message is offered. What it waited on until now
    /// is still what the time ran out on.
    fn go_on(&self) -> Result<()> {
        if self.expired() {
            return Err(Error::Timeout);
        }
        Ok(())
    }
    fn local(&self) {
        self.change(Self::NETWORK, Self::LOCAL);
        self.change(Self::PARTIAL, Self::LOCAL);
    }
    /// A wait that already is on the network goes on, whatever the time.
    fn network(&self) {
        if self.waiting.load(Relaxed) == Self::LOCAL {
            let next = if self.expired() {
                Self::LATE
            } else {
                Self::NETWORK
            };
            self.change(Self::LOCAL, next);
        }
    }
    /// The first address of a dial was tried, or the last. The dial had found
    /// that it was not too late, and a second look could only contradict it.
    fn peer(&self, all_tried: bool) {
        let next = if all_tried {
            Self::NETWORK
        } else {
            Self::PARTIAL
        };
        self.change(Self::LOCAL, next);
        self.change(Self::PARTIAL, next);
    }
    /// A lookup's worker thread and the attempt never write at the same time:
    /// the attempt waits for the worker.
    fn change(&self, from: u8, to: u8) {
        if self.waiting.load(Relaxed) == from {
            self.waiting.store(to, Relaxed);
        }
    }
    /// Has a lookup or a dial say what it waits on while it runs.
    fn waits(self: &Arc<Self>) -> Waits {
        let this = Arc::clone(self);
        Waits::new(move |wait| match wait {
            Wait::Local => this.local(),
            Wait::Resolver => this.network(),
            Wait::Peer { all_tried } => this.peer(all_tried),
        })
    }
    /// An error with what it interrupted. The result of an operation that
    /// began too late is not used, whatever it was.
    fn judge(&self, error: Error) -> (Error, Phase) {
        match self.waiting.load(Relaxed) {
            Self::LOCAL => (error, Phase::Local),
            Self::NETWORK => (error, Phase::Network),
            Self::PARTIAL => (error, Phase::PartialDial),
            _ => (Error::Timeout, Phase::Local),
        }
    }
    /// Run the attempt until its end. The work is polled before the timer,
    /// so an operation that ended in time is not taken for a silent one.
    async fn run<T>(
        &self,
        work: impl Future<Output = Result<T>>,
    ) -> std::result::Result<T, (Error, Phase)> {
        let result = future::or(
            async {
                let work = async {
                    self.start()?;
                    work.await
                };
                work.await.map_err(|e| self.judge(e))
            },
            async {
                self.end.wait().await;
                Err(self.judge(Error::Timeout))
            },
        )
        .await;
        match result {
            // The work was done, so the timeout is no evidence about the peer.
            Ok(_) if self.expired() => Err((Error::Timeout, Phase::Local)),
            result => result,
        }
    }
}

struct AttemptProgress {
    attempt: Arc<Attempt>,
    reach: Arc<ProgressMark>,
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
            && !matches!(
                self,
                Error::Dial {
                    source: DialError::NoRoute(_),
                    ..
                }
            )
            && matches!(reach, Reach::Dialing | Reach::TlsAnswered)
            && (!matches!(self, Error::Timeout)
                || phase == Phase::Network && budget != Budget::Shared)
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

impl ProxyConnector {
    /// On the clock that the resolver was given, if any.
    pub fn new(resolver: Resolver) -> Self {
        let lists = Arc::clone(resolver.clock());
        let own = resolver.given_clock().cloned();
        Self::on(resolver, lists, own)
    }

    /// `clock` times the connections opened here, and what is remembered of
    /// refused logins and of proxies that are down. The latter outlives a
    /// connection and is shared by every clone, so the clock has to as well.
    ///
    /// Through an [`HttpConnector`](crate::HttpConnector) a connection runs on
    /// the clock of the HTTP client or the WebSocket dialer that asks for it,
    /// this connector's own time limit included.
    pub fn new_with_clock(resolver: Resolver, clock: Arc<dyn Clock>) -> Self {
        Self::on(resolver, Arc::clone(&clock), Some(clock))
    }

    fn on(resolver: Resolver, lists: Arc<dyn Clock>, clock: Option<Arc<dyn Clock>>) -> Self {
        Self {
            clock,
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
            shared: Arc::new(Shared {
                logins: Logins::new(Arc::clone(&lists)),
                down: DownList::new(lists),
            }),
        }
    }
    /// Supplies entropy for tunnel and forwarding Digest authentication.
    pub fn with_entropy(mut self, entropy: Arc<dyn straumr_tls::tls::EntropySource>) -> Self {
        self.entropy = entropy;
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
    ///
    /// This includes connect timeouts detected by the connector. The HTTP
    /// request's total timeout can cancel it before it has an error to report.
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
        match self.resolver.lookup_async(target).await?.first() {
            Some(Route::Proxy(p)) if self.shared.logins.refused(p) => {
                Err(Error::AuthenticationRejected)
            }
            _ => Ok(()),
        }
    }

    /// Open a stream to the target on async-io sockets. It works under any
    /// executor. TLS to the origin is up to the caller.
    pub async fn connect(&self, target: &Target) -> Result<Tunnel> {
        self.tunnel(target, Driver::Blocking).await
    }
    /// The same on sockets of the tokio runtime this is called in.
    #[cfg(feature = "tokio")]
    pub async fn connect_tokio(&self, target: &Target) -> Result<Tunnel> {
        self.tunnel(target, Driver::Tokio).await
    }
    async fn tunnel(&self, target: &Target, reactor: Driver) -> Result<Tunnel> {
        let clock = self.clock.clone().unwrap_or_else(|| reactor.clock());
        let plan = Plan {
            end: Cutoff::after(clock, self.timeout),
            budget: Budget::Full,
            mode: Mode::Tunnel,
        };
        let opened = self.open(target, None, reactor, self.keepalive, plan);
        self.report(target, opened.await.map(|(t, _)| t))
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
    /// The time under a deadline from outside, and whose limit it is.
    #[cfg(feature = "http-connector")]
    pub(crate) fn within(&self, outer: &Cutoff) -> (Cutoff, Budget) {
        let (end, first) = outer.cap(self.timeout);
        let budget = match first {
            straumr_time::Limit::Added => Budget::Full,
            straumr_time::Limit::Outer => Budget::Shared,
        };
        (end, budget)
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
        let lookup = self.resolver.lookup_async(target);
        // A late poll of the lookup could start more work. Only Attempt::run
        // needs a final poll to learn whether a proxy answered.
        let mut routes = plan.end.race(lookup, Error::Timeout).await?;
        self.shared.down.order(&mut routes, self.down_ttl);
        let asked = match address {
            Some(a) => target.at_address(a)?,
            None => target.clone(),
        };
        let mut last = Error::Timeout;
        for (index, route) in routes.iter().enumerate() {
            let share = plan.share(routes.len() - index);
            // Without time a route is not tried, so it has not failed either.
            if share.end.expired() {
                return Err(Error::Timeout);
            }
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
        let current = Arc::new(Attempt::new(plan.end));
        let Route::Proxy(proxy) = route else {
            let work = async {
                let waits = current.waits();
                let list = resolve(&target.host(), target.port, &waits)
                    .await
                    .map_err(Error::origin_dial)?;
                current.start()?;
                let socket = dial(list, reactor, keepalive, &current.end, &waits)
                    .await
                    .map_err(Error::origin_dial)?;
                Ok((Tunnel(Inner::Tcp(socket)), None))
            };
            return current
                .run(work)
                .await
                .map_err(|(error, phase)| error.fallback(Reach::Dialing, None, phase));
        };

        let mut seen = AttemptProgress {
            attempt: Arc::clone(&current),
            reach: Arc::default(),
            refusal: None,
        };
        let work = self.via_proxy(proxy, target, reactor, keepalive, plan.mode, &mut seen);
        match current.run(work).await {
            Ok(opened) => {
                self.shared.down.recovered(proxy);
                Ok(opened)
            }
            Err((error, phase)) => {
                let reach = seen.reach.get();
                if error.marks_down(reach, plan.budget, phase) {
                    self.shared.down.mark(proxy);
                    straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyMarkedDown);
                }
                Err(error.fallback(reach, seen.refusal, phase))
            }
        }
    }

    pub(crate) async fn admit(&self, proxy: &Proxy) -> Result<Option<Permit>> {
        self.shared.logins.admit(proxy, self.login_backoff).await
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
            let list = resolve(&bare(&target.host), target.port, &seen.attempt.waits())
                .await
                .map_err(Error::origin_dial)?;
            seen.attempt.start()?;
            let list: Vec<_> = list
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
            // Before the request is made: that can use up a Digest nonce count.
            seen.attempt.start()?;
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
    /// A stream to the proxy itself.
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
        seen.attempt.start()?;
        let session = if proxy.scheme == crate::Scheme::Https {
            let session = self.proxy_tls.client(&host, offer).await;
            Some(session.map_err(Error::ProxyTlsSetup)?)
        } else {
            None
        };
        seen.attempt.start()?;
        seen.reach.advance(Reach::Dialing);
        let waits = seen.attempt.waits();
        let list = resolve(&host, proxy.port, &waits)
            .await
            .map_err(Error::proxy_dial)?;
        seen.attempt.start()?;
        let socket = dial(list, reactor, keepalive, &seen.attempt.end, &waits)
            .await
            .map_err(Error::proxy_dial)?;
        let Some(session) = session else {
            seen.reach.advance(Reach::ProxyReady);
            return Ok(Tunnel(Inner::Tcp(socket)));
        };
        seen.attempt.start()?;
        let socket = Heard {
            socket,
            first_byte: Some(Arc::clone(&seen.reach)),
            handshake: Some(Arc::clone(&seen.attempt)),
        };
        match session.open(socket).await {
            Ok(mut tls) => {
                tls.get_mut().handshake = None;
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
    // Only this stream's own errors are of the proxy's TLS. An error of a login
    // provider can look the same and is about something else.
    let over_tls = io.is_tls();
    let failed = |error: io::Error| match straumr_tls::tls::Error::of(&error) {
        // An end that is only not announced is that of the connection.
        Some(tls) if over_tls && *tls != straumr_tls::tls::Error::Truncated => Error::ProxyTls {
            source: error,
            fault: crate::ProxyTlsFault::Handshake,
        },
        _ => handshake_io_error(error),
    };
    // Whether the message to write was begun.
    let started = AtomicBool::new(false);
    std::future::poll_fn(|cx| {
        let io = std::cell::RefCell::new((&mut *io, cx));
        let permit = std::cell::RefCell::new(&mut *permit);
        poll_drive(
            handshake,
            &mut flushed,
            failed,
            |bytes, secret| {
                if started.swap(true, Relaxed) {
                    seen.attempt.go_on()?;
                } else {
                    seen.attempt.start_message()?;
                }
                let (io, cx) = &mut *io.borrow_mut();
                let mut write = || Pin::new(&mut **io).poll_write(cx, bytes).map_err(failed);
                if secret && let Some(permit) = permit.borrow_mut().as_mut() {
                    return permit.poll_send(write);
                }
                write()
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
                started.store(false, Relaxed);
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
struct Wire(io::Error);
impl fmt::Debug for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        straumr_http::SafeDebug(&self.0).fmt(f)
    }
}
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
/// A handshake that fails returns the socket's error as it was, mark and all.
fn fault(e: &io::Error) -> crate::ProxyTlsFault {
    use crate::ProxyTlsFault;
    let tls = straumr_tls::tls::Error::of(e);
    if tls.is_some_and(|tls| tls.certificate().is_some()) {
        return ProxyTlsFault::Certificate;
    }
    let truncated = tls.is_some_and(|tls| *tls == straumr_tls::tls::Error::Truncated);
    if truncated
        || e.get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Wire>)
    {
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
    handshake: Option<Arc<Attempt>>,
}
impl Heard {
    fn observe<T>(&self, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        let Some(attempt) = &self.handshake else {
            return poll;
        };
        match poll {
            Poll::Pending => {
                attempt.network();
                Poll::Pending
            }
            // The driver tries again at once: nothing has ended.
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => Poll::Ready(Err(e)),
            Poll::Ready(result) => {
                attempt.local();
                Poll::Ready(result.map_err(|e| io::Error::new(e.kind(), Wire(e))))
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
        match Pin::new(&mut this.socket).poll_flush(cx) {
            // The driver flushes on every poll, with nothing written too. That
            // does not end the wait for the proxy's answer.
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            flushed => this.observe(flushed),
        }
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
    /// Whether TLS with the proxy is what its errors come from.
    pub(crate) fn is_tls(&self) -> bool {
        matches!(self.0, Inner::Tls(_))
    }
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
        Error::Dial { target, source } => match (source, target) {
            (DialError::Expired, _) => Cause::Timeout,
            (DialError::Local(e), _) => Cause::LocalSocket(e.kind()),
            (DialError::NoRoute(e), _) => Cause::NoRoute(e.kind()),
            (DialError::Unreachable(e) | DialError::Silent(e), DialTarget::Origin) => {
                Cause::OriginUnreachable(e.kind())
            }
            (DialError::Unreachable(e) | DialError::Silent(e), DialTarget::Proxy) => {
                Cause::ProxyUnreachable(e.kind())
            }
            // Not known here, so nobody is blamed.
            (source, _) => Cause::Io(source.io().map_or(io::ErrorKind::Other, io::Error::kind)),
        },
        Error::Io(error) => Cause::Io(error.kind()),
        Error::Timeout => Cause::Timeout,
        Error::OriginTls(_) => Cause::OriginTls,
        Error::ProxyTls { fault, .. } => Cause::ProxyTls {
            certificate: *fault == crate::ProxyTlsFault::Certificate,
        },
        Error::ProxyTlsSetup(_) | Error::OriginTlsSetup(_) => Cause::Invalid,
        Error::AuthenticationRequired | Error::AuthenticationRejected | Error::LoginProvider(_) => {
            Cause::Authentication
        }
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
            Error::proxy_dial(DialError::NoRoute(io())).fallback(
                Reach::Dialing,
                Some(Error::Socks(3)),
                net
            ),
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

    /// A timeout of the socket ends TLS for good, and is still the socket's.
    #[test]
    fn a_write_that_times_out_in_the_handshake_is_the_transports() {
        struct Late;
        impl AsyncRead for Late {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for Late {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                let error = io::Error::from(io::ErrorKind::TimedOut);
                Poll::Ready(Err(io::Error::new(error.kind(), Wire(error))))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let error = futures_lite::future::block_on(async {
            let policy = TlsPolicy::dangerously_accept_invalid_certificates();
            let session = policy.client("proxy.example", &[]).await.unwrap();
            session.open(Late).await.unwrap_err()
        });
        let source = error;
        let error = Error::ProxyTls {
            fault: fault(&source),
            source,
        };
        assert!(error.marks_down(Reach::Dialing, Budget::Full, Phase::Network));
        let routed = error.fallback(Reach::Dialing, None, Phase::Network);
        assert!(matches!(routed, Failure::Retry(_)));
    }

    /// An address that nobody tried is no evidence, and what was found out
    /// about others before the time ran out is not all there is to know.
    #[test]
    fn a_dial_without_time_is_a_timeout() {
        use straumr_http::socket::DialError::Expired;
        for error in [Error::proxy_dial(Expired), Error::origin_dial(Expired)] {
            assert!(matches!(error, Error::Timeout));
        }
    }

    /// Whose failure it was, for whom looks at the diagnostics.
    #[test]
    fn a_route_failure_is_reported_by_whose_it_is() {
        use straumr_diagnostics::{Event, ProxyRouteFailure as Cause};
        let kind = io::ErrorKind::Other;
        let cause = |error: &Error| match route_failure(true, error) {
            Event::ProxyRouteFailed { cause, .. } => cause,
            event => panic!("{event:?}"),
        };
        for (dialled, proxy, origin) in [
            (
                DialError::Unreachable as fn(_) -> _,
                Cause::ProxyUnreachable(kind),
                Cause::OriginUnreachable(kind),
            ),
            (
                DialError::Silent,
                Cause::ProxyUnreachable(kind),
                Cause::OriginUnreachable(kind),
            ),
            (
                DialError::NoRoute,
                Cause::NoRoute(kind),
                Cause::NoRoute(kind),
            ),
            (
                DialError::Local,
                Cause::LocalSocket(kind),
                Cause::LocalSocket(kind),
            ),
        ] {
            assert_eq!(cause(&Error::proxy_dial(dialled(kind.into()))), proxy);
            assert_eq!(cause(&Error::origin_dial(dialled(kind.into()))), origin);
        }
    }

    /// The limit that is first decides whether a timeout is the proxy's.
    #[cfg(feature = "http-connector")]
    #[test]
    fn a_shorter_deadline_from_outside_is_shared() {
        struct Still(std::time::Instant);
        impl Clock for Still {
            fn now(&self) -> std::time::Instant {
                self.0
            }
            fn sleep_until(&self, _: std::time::Instant) -> straumr_http::Sleep {
                Box::pin(std::future::pending())
            }
        }
        let clock = Arc::new(Still(crate::tuning::monotonic_now()));
        let second = Duration::from_secs(1);
        for (own, outer, budget) in [
            (second, second * 2, Budget::Full),
            (second, second, Budget::Full),
            (second * 2, second, Budget::Shared),
            (second, Duration::MAX, Budget::Full),
            (Duration::MAX, second, Budget::Shared),
            (Duration::MAX, Duration::MAX, Budget::Full),
        ] {
            let c = ProxyConnector::default().with_timeout(own);
            let (end, first) = c.within(&Cutoff::after(Arc::<Still>::clone(&clock), outer));
            assert!(first == budget, "{own:?} {outer:?}");
            assert_eq!(end.left(), own.min(outer));
        }
    }

    /// Only a wait on the network that began in time is evidence, and it stays
    /// that when it is polled late. What begins late counts for nothing, not
    /// even with a failure of its own.
    #[test]
    fn what_begins_too_late_is_no_evidence() {
        use std::time::Instant;
        struct Manual(std::sync::Mutex<Instant>);
        impl Clock for Manual {
            fn now(&self) -> Instant {
                *self.0.lock().unwrap()
            }
            fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
                Box::pin(std::future::pending())
            }
        }
        let refused = || {
            Error::proxy_dial(DialError::Unreachable(
                io::ErrorKind::ConnectionRefused.into(),
            ))
        };
        // Whether each step comes before or after the end, and the verdict on
        // a refusal and on a timeout.
        let begin = |a: &Attempt| a.network();
        // The dial judged the time itself.
        let peer = |a: &Attempt| a.peer(true);
        let answered = |a: &Attempt| a.local();
        let next = |a: &Attempt| drop(a.start());
        let message = |a: &Attempt| drop(a.start_message());
        let more = |a: &Attempt| drop(a.go_on());
        type Do<'a> = &'a dyn Fn(&Attempt);
        for (early, late, refusal, network) in [
            (&[&begin as Do<'_>][..], &[][..], true, true),
            (&[&begin], &[&begin], true, true),
            (&[&begin], &[&answered], true, false),
            (&[&begin], &[&answered, &begin], false, false),
            (&[&begin, &next], &[&begin], false, false),
            (&[&begin], &[&next], false, false),
            (&[], &[&begin], false, false),
            (&[], &[&begin, &answered], false, false),
            (&[], &[], true, false),
            (&[&begin, &next, &begin], &[], true, true),
            // A message begun in time and never taken, and one begun late.
            (&[&message], &[&more], true, true),
            (&[&begin], &[&message], false, false),
            (&[], &[&peer], true, true),
            (&[&begin], &[&next, &peer], false, false),
        ] as [(&[Do<'_>], &[Do<'_>], bool, bool); 14]
        {
            let start = crate::tuning::monotonic_now();
            let clock = Arc::new(Manual(std::sync::Mutex::new(start)));
            let second = Duration::from_secs(1);
            let attempt = Attempt::new(Cutoff::after(Arc::<Manual>::clone(&clock), second));
            early.iter().for_each(|step| step(&attempt));
            *clock.0.lock().unwrap() += second;
            late.iter().for_each(|step| step(&attempt));
            let (error, phase) = attempt.judge(refused());
            assert_eq!(matches!(error, Error::Dial { .. }), refusal);
            assert_eq!(phase == Phase::Network, network);
            assert!(attempt.start().is_err() && attempt.go_on().is_err());
        }
    }

    /// Time that ran out before every address was tried lets the next route be
    /// tried and says nothing about the proxy. A local failure outweighs it.
    #[test]
    fn a_partial_dial_is_no_evidence_against_the_proxy() {
        let clock = Arc::new(straumr_http::SystemClock);
        let attempt = Arc::new(Attempt::new(Cutoff::after(clock, Duration::from_secs(60))));
        let waits = |wait: Option<bool>| match wait {
            Some(all_tried) => attempt.peer(all_tried),
            None => attempt.local(),
        };
        let phase = || attempt.judge(Error::Timeout).1;
        for (heard, expected, retry, down) in [
            (&[][..], Phase::Local, false, false),
            (&[Some(false)], Phase::PartialDial, true, false),
            (&[Some(true)], Phase::Network, true, true),
            (&[Some(false), Some(true)], Phase::Network, true, true),
            (&[Some(false), None], Phase::Local, false, false),
        ] {
            attempt.start().unwrap();
            heard.iter().copied().for_each(waits);
            assert_eq!(phase(), expected, "{heard:?}");
            for budget in [Budget::Full, Budget::Shared] {
                assert_eq!(
                    Error::Timeout.marks_down(Reach::Dialing, budget, expected),
                    down && budget == Budget::Full
                );
            }
            // An error that names its own cause needs no phase.
            assert!(Error::Closed.marks_down(Reach::Dialing, Budget::Full, expected));
            let routed = Error::Timeout.fallback(Reach::Dialing, None, expected);
            assert_eq!(matches!(routed, Failure::Retry(_)), retry);
        }
    }

    /// The proxy listens on the second address of its name only. Its share of
    /// the time ends behind each reading of the clock in turn, until the
    /// direct route is used and the second address was never tried.
    #[test]
    fn a_proxy_with_an_untried_address_stays_up() {
        use std::{net::TcpListener, sync::Mutex, time::Instant};
        struct Jump {
            start: Instant,
            reads: Mutex<usize>,
            at: usize,
        }
        impl Clock for Jump {
            fn now(&self) -> Instant {
                let mut reads = self.reads.lock().unwrap();
                *reads += 1;
                let passed = if *reads > self.at { 6 } else { 0 };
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
        let second = crate::testing::Server::on(second, move |peer| {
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
                start: crate::tuning::monotonic_now(),
                reads: Mutex::default(),
                at,
            }));
            let opened = future::block_on(c.connect(&target));
            // Connections are served in order: any earlier one is the proxy's.
            let own = TcpStream::connect(second.address()).unwrap();
            let own = own.local_addr().unwrap();
            let tried = std::iter::from_fn(|| seen.recv().ok())
                .take_while(|from| *from != own)
                .count();
            let untried = opened.is_ok() && tried == 0;
            assert!(!untried || !c.shared.down.holds(&proxy), "{at}");
            untried
        });
        assert!(untried, "the time never ended between the two addresses");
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
