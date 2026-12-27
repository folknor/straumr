//! Takes a target through its routes to an open stream.
use crate::{
    ConnectError, ConnectStep, DialStep, DialTarget, Error, FailedRoute, Found, Handshake, Limits,
    LoginProvider, Network, NetworkStream, Proxy, Resolver, Result, Route, RouteTaken,
    SystemNetwork, Target, TimeLimit, TlsPolicy,
    down::{DownList, Reader, Tunnels, Wait},
    drive::{Line, Progress, poll_drive},
    forward::{Forward, Mode},
    host::bare,
    logins::{Helped, Logins, Permit},
    network::{Dial, Lookup, Means, News, Term},
    route::Way,
    socket::{DialError, Driver},
    tls::TlsStream,
    unclaimed::{Leave, Unclaimed, last_words},
};
use futures_lite::{AsyncRead, AsyncWrite, future};
#[cfg(feature = "system-trust")]
use std::sync::OnceLock;
use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, LazyLock, Weak,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use straumr_base::Lock;
use straumr_diagnostics::{Event, ProxyRoute, report};
use straumr_http::{
    Clock, Cutoff, DialContext, DialOptions, Socks5Reply, SocksReply, socket::known_host,
};
use straumr_time::TimedSocket;

mod job;
mod search;
use search::Search;

type Observer = dyn Fn(&Target, &ConnectError) + Send + Sync;
type Connected<T> = std::result::Result<T, ConnectError>;
/// Both lists keep the one clock they were made with. An attempt can be on
/// any other, which nobody else could compare with.
struct Shared {
    clock: Arc<dyn Clock>,
    logins: Logins,
    down: DownList,
}
impl Shared {
    fn new(clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            logins: Logins::new(Arc::clone(&clock)),
            down: DownList::new(Arc::clone(&clock)),
            clock,
        })
    }
}

/// Opens connections along the routes a `Resolver` chooses.
///
/// Make one and share it between clients and between reconnects. It remembers which
/// logins were refused until [`Self::clear_refusal`] or [`Self::clear_refusals`],
/// and which proxies are down.
/// Clones have that memory in common. With one made anew for each attempt, a wrong
/// password goes out every time, which can lock the account.
///
/// [`Self::shared`] gives the whole process one that follows the system. One from
/// [`Self::new`] has a memory of its own. There is no `Default`, which would not say
/// which of the two it is.
///
/// The next route is tried only when a proxy has not answered: no connection or
/// not a byte, TLS included. One that is only silent when its part of the time is over is
/// still waited for beside the next, and the first to open is used. A refusal, a broken
/// reply and a proxy that fails to authenticate itself are final. Only a proxy that was
/// passed over for that one, because it had not answered before, still gets its turn then.
#[derive(Clone)]
pub struct ProxyConnector {
    pub(crate) entropy: Arc<dyn straumr_crypto::rng::EntropySource>,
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
    network: Arc<dyn Network>,
    shared: Arc<Shared>,
    overrides: Overrides,
}

/// Record which opaque policies were supplied without asking application
/// code to describe itself, even through Debug.
#[derive(Clone, Default, Debug)]
struct Overrides {
    network: bool,
    entropy: bool,
    proxy_tls: bool,
    origin_tls: bool,
}
impl fmt::Debug for ProxyConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConnector")
            .field("resolver", &self.resolver)
            .field("timeout", &self.timeout)
            .field("standalone_keepalive", &self.keepalive)
            .field("limits", &self.limits)
            .field("down_ttl", &self.down_ttl)
            .field("socks_addresses", &self.socks_addresses)
            .field("login_backoff", &self.login_backoff)
            .field("login_provider", &self.provider.is_some())
            .field("observer", &self.observer.is_some())
            .field("custom_clock", &self.clock.is_some())
            .field("overrides", &self.overrides)
            .finish_non_exhaustive()
    }
}

pub(crate) struct Plan {
    pub end: Cutoff,
    /// Whose limit `end` comes from.
    pub limit: TimeLimit,
    /// `end` is only a part of the time under that limit.
    pub shared_out: bool,
    pub mode: Mode,
}

impl Plan {
    /// The first of so many equal parts.
    fn share(&self, remaining: usize) -> Self {
        let count = u32::try_from(remaining).unwrap_or(u32::MAX);
        Self {
            end: self.end.share(count),
            shared_out: self.shared_out || remaining > 1,
            ..*self
        }
    }
    /// For a route that is not cut short for the others.
    fn whole(&self) -> Self {
        Self {
            end: self.end.clone(),
            ..*self
        }
    }
    pub fn timeout(&self, step: ConnectStep) -> Error {
        Error::Timeout {
            step,
            limit: self.limit,
            shared_out: self.shared_out,
        }
    }
}

enum Failure {
    Retry(Error),
    Final(Error),
}

/// What the end of an attempt says against its proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evidence {
    Nothing,
    /// The proxy could not be reached.
    Failed,
    /// The proxy itself did not answer for so long.
    Silent(Duration),
    /// It took the connection, and then nothing came in answer to the request for so
    /// long. Any proxy is silent while it waits for an origin that is.
    Unanswered(Duration),
}

/// An error with what it interrupted, and how long that had been waited for.
type Judged = (Error, Phase, Duration);
type Opened = (Tunnel, Option<Forward>);
/// The stream comes first, so that it is dropped before the login is let go of: another
/// connection can try the password from then on.
type Reached = (Unclaimed<Inner>, Option<Forward>);

/// Progress survives cancellation, reconnects and retries of SOCKS addresses.
/// TLS can send a byte before the proxy stream is ready. That forbids
/// fallback even when a failed TLS handshake still marks the proxy down.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, PartialOrd, Ord)]
enum Reach {
    #[default]
    NotStarted,
    Dialing,
    TlsAnswered,
    ProxyReady,
    Answered,
}

#[derive(Default)]
struct ProgressMark(Lock<Reach>);

impl ProgressMark {
    fn advance(&self, next: Reach) {
        let mut reach = self.0.lock();
        *reach = (*reach).max(next);
    }
    fn get(&self) -> Reach {
        *self.0.lock()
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

/// The time of one route, and what the attempt is waiting on. An
/// executor that was held up polls the attempt once more after the time is
/// up. That poll may see how the operation in flight ended, but it must not
/// start another one, and whatever begins that late is no evidence about the
/// peer: only a wait on the network that began in time is.
///
/// It also knows the step it is in, for whoever is told of a timeout. That
/// decides nothing.
struct Attempt {
    plan: Plan,
    waiting: Lock<Waiting>,
    /// See [`Attempt::end_early`].
    last: Lock<Option<Instant>>,
}

/// A late start is terminal. Keep the previous step for its timeout.
#[derive(Clone, Copy)]
struct Waiting {
    phase: Option<Phase>,
    step: ConnectStep,
    /// How much time there was for the peer when it began to be what is waited for. If
    /// the time runs out on this, the peer was silent for that long.
    given: Duration,
    /// See [`Attempt::end_early`].
    beyond: Duration,
}

impl Attempt {
    fn new(plan: Plan) -> Self {
        Self {
            plan,
            waiting: Lock::new(Waiting {
                phase: Some(Phase::Local),
                step: ConnectStep::Routes,
                given: Duration::ZERO,
                beyond: Duration::ZERO,
            }),
            last: Lock::default(),
        }
    }
    fn step(&self) -> ConnectStep {
        self.waiting.lock().step
    }
    fn timeout(&self) -> Error {
        self.plan.timeout(self.step())
    }
    /// A DNS worker checks the same cutoff when it leaves the queue. The
    /// worker's current runtime need not be the one that began the attempt.
    fn expired(&self) -> bool {
        self.plan.end.expired()
    }
    /// The same, or that it is about to be given up: see [`Self::end_early`].
    fn is_late(&self) -> bool {
        let left = self.plan.end.left();
        left <= self.waiting.lock().beyond
    }
    /// Asked before each operation of the attempt. If it is too late for this one,
    /// the one before is what took the time.
    fn start(&self, step: ConnectStep) -> Result<()> {
        self.admit(Phase::Local, step)
    }
    /// Asked before the first byte of each message to the proxy.
    fn start_message(&self) -> Result<()> {
        self.admit(Phase::Network, ConnectStep::Handshake)
    }
    fn admit(&self, phase: Phase, step: ConnectStep) -> Result<()> {
        let left = self.plan.end.left();
        let mut wait = self.waiting.lock();
        if left <= wait.beyond || wait.phase.is_none() {
            wait.phase = None;
            return Err(self.plan.timeout(wait.step));
        }
        *wait = Waiting {
            phase: Some(phase),
            step,
            given: if phase == Phase::Network {
                left
            } else {
                Duration::ZERO
            },
            beyond: wait.beyond,
        };
        Ok(())
    }
    /// A failed lookup or dial. One that ran out of time did so at the end of this
    /// attempt. It cannot have if there is time left: then a [`Network`] has given up for
    /// a reason that it does not tell.
    fn undialled(&self, target: DialTarget, step: DialStep) -> impl Fn(DialError) -> Error {
        move |source| {
            let source = match source {
                DialError::Expired if self.expired() => return self.timeout(),
                DialError::Expired => DialError::Local(DialError::Expired.into()),
                source => source,
            };
            Error::Dial {
                target,
                step,
                source,
            }
        }
    }
    /// Asked before more of a message is offered. What it waited on until now
    /// is still what the time ran out on.
    fn go_on(&self) -> Result<()> {
        if self.is_late() {
            return Err(self.timeout());
        }
        Ok(())
    }
    fn local(&self) {
        // As in `network`, the clock is not asked under a lock.
        self.here(self.plan.end.left());
    }
    fn here(&self, left: Duration) {
        let mut wait = self.waiting.lock();
        let late = !wait.beyond.is_zero() && left <= wait.beyond;
        if !late && wait.phase.is_some() {
            wait.phase = Some(Phase::Local);
            wait.given = Duration::ZERO;
        }
    }
    fn network(&self) {
        // The clock can call application code. Check again after it returns.
        if self.waiting.lock().phase == Some(Phase::Local) {
            self.begun(self.plan.end.left());
        }
    }
    fn begun(&self, left: Duration) {
        let mut wait = self.waiting.lock();
        if wait.phase == Some(Phase::Local) {
            wait.phase = (left > wait.beyond).then_some(Phase::Network);
            wait.given = left;
        }
    }
    /// The dial already checked its deadline. Only weigh the supplied time,
    /// once for the first address and again when all have been tried.
    fn peer(&self, all_tried: bool, left: Duration) {
        let next = if all_tried {
            Phase::Network
        } else {
            Phase::PartialDial
        };
        let mut wait = self.waiting.lock();
        let late = !wait.beyond.is_zero() && left <= wait.beyond;
        if !late && wait.phase.is_some() && wait.phase != Some(next) {
            wait.phase = Some(next);
            wait.given = left;
        }
    }
    /// Has a lookup or a dial say what it waits on while it runs.
    fn term(self: &Arc<Self>) -> Term {
        let this = Arc::clone(self);
        Term::new(move |news| match news {
            News::Here { left } => this.here(left),
            News::Resolver { left } => this.begun(left),
            News::Asked { left } => this.peer(true, left),
            News::Peer { all_tried, left } => this.peer(all_tried, left),
        })
    }
    /// The addresses of a host. None, unless one is needed, if the network connects by name.
    async fn lookup(
        self: &Arc<Self>,
        network: &dyn Network,
        target: DialTarget,
        (host, port): (&str, u16),
        needs_address: bool,
        means: &Means,
    ) -> Result<Vec<SocketAddr>> {
        let step = DialStep::Lookup;
        self.start(ConnectStep::Dial(target, step))?;
        let found = if let Some(list) = known_host(host, port) {
            Ok(Found::Addresses(list))
        } else {
            let term = self.term();
            let end = self.plan.end.clone();
            let context = means.context.clone();
            let peer = (host, port);
            let ask = Lookup::new(target, peer, needs_address, context, end, term.report());
            network.lookup(ask).await
        };
        let list = match found {
            Ok(Found::Addresses(list)) if list.is_empty() => {
                Err(DialError::Unreachable(io::ErrorKind::NotFound.into()))
            }
            Ok(Found::Addresses(mut list)) => {
                list.iter_mut().for_each(|address| address.set_port(port));
                Ok(list)
            }
            Ok(Found::ByName) if needs_address => {
                Err(DialError::Local(io::ErrorKind::InvalidData.into()))
            }
            Ok(Found::ByName) => Ok(Vec::new()),
            Err(error) => Err(error),
        };
        list.map_err(self.undialled(target, step))
    }
    /// Look the host up and connect to it.
    async fn dial(
        self: &Arc<Self>,
        network: &dyn Network,
        target: DialTarget,
        peer: (&str, u16),
        means: &Means,
    ) -> Result<NetworkStream> {
        let list = self.lookup(network, target, peer, false, means).await?;
        let step = DialStep::Connect;
        self.start(ConnectStep::Dial(target, step))?;
        let term = self.term();
        let end = self.plan.end.clone();
        let ask = Dial::new(target, peer, list, means.clone(), end, term.report());
        let stream = network.connect(ask).await;
        drop(term);
        let stream = stream.map_err(self.undialled(target, step))?;
        if means.needs_socket && !stream.is_socket() {
            // Now, and not once a proxy has heard the login.
            return Err(Error::Unsupported(
                crate::UnsupportedFeature::BlockingStream,
            ));
        }
        Ok(stream)
    }
    /// An error with what it interrupted, and how long that would have been waited
    /// for: whose limit ended it is no evidence. The result of an operation that
    /// began too late is not used, whatever it was.
    fn judge(&self, error: Option<Error>) -> Judged {
        // A Term can still report until cancellation drops it. Freeze all
        // evidence together, before dropping any application error.
        let wait = *self.waiting.lock();
        let timeout = || self.plan.timeout(wait.step);
        let Some(phase) = wait.phase else {
            return (timeout(), Phase::Local, Duration::ZERO);
        };
        (error.unwrap_or_else(timeout), phase, wait.given)
    }
    /// It is given up at `end`, when `beyond` of its time is left, and not polled after that,
    /// since the network was told of more time. A poll that began before can pass it. What
    /// comes after that changes nothing about what was waited for then.
    ///
    /// The work has to be polled again to see to it.
    fn end_early(&self, end: Instant, beyond: Duration) {
        *self.last.lock() = Some(end);
        self.waiting.lock().beyond = beyond;
    }
    /// The turn of this route is over and its time is not: `beyond` of it was to be left
    /// then. A wait counts only if it began before that, however late this is asked.
    fn turn_over(&self, beyond: Duration) -> (Error, Phase) {
        let wait = *self.waiting.lock();
        let phase = wait.phase.filter(|_| wait.given > beyond);
        (self.part_over(wait.step), phase.unwrap_or(Phase::Local))
    }
    /// The same if nobody waits for it any more at `now`.
    fn given_up(&self, now: Instant) -> Judged {
        let wait = *self.waiting.lock();
        let left = self.plan.end.end().left(now);
        let waited = wait.given.saturating_sub(left);
        let phase = wait.phase.unwrap_or(Phase::Local);
        (self.part_over(wait.step), phase, waited)
    }
    fn part_over(&self, step: ConnectStep) -> Error {
        Error::Timeout {
            step,
            limit: self.plan.limit,
            shared_out: true,
        }
    }
    /// Run the attempt until its end. The work is polled before the timer,
    /// so an operation that ended in time is not taken for a silent one.
    ///
    /// Every limit is seen to in here, and not by the caller, who may not be polled while
    /// somebody else polls this.
    async fn run<T>(
        &self,
        work: impl Future<Output = Result<T>>,
    ) -> std::result::Result<T, Judged> {
        let mut work = std::pin::pin!(async {
            self.start(self.step())?;
            work.await
        });
        let (mut last, mut end) = (self.plan.end.alarm(), self.plan.end.alarm());
        std::future::poll_fn(|cx| {
            let early = *self.last.lock();
            if let Some(early) = early {
                last.set(early.into());
                if last.poll(cx).is_ready() {
                    // However late this is.
                    return Poll::Ready(Err(self.given_up(early)));
                }
            }
            if let Poll::Ready(done) = work.as_mut().poll(cx) {
                return Poll::Ready(self.accept(done.map_err(|e| self.judge(Some(e)))));
            }
            std::task::ready!(end.poll(cx));
            Poll::Ready(self.accept(Err(self.judge(None))))
        })
        .await
    }
    /// What came of it, for whoever gets it now. A connection that is there is of no use after
    /// the time: whether it took that long, or its caller did not come for it.
    fn accept<T>(&self, done: std::result::Result<T, Judged>) -> std::result::Result<T, Judged> {
        let early = *self.last.lock();
        if let Some(early) = early
            && matches!(done, Ok(_) | Err((Error::Timeout { .. }, ..)))
            && early <= self.plan.end.clock().now()
        {
            return Err(self.given_up(early));
        }
        match done {
            // The work was done, so the timeout is no evidence about the peer.
            Ok(_) if self.expired() => Err((self.timeout(), Phase::Local, Duration::ZERO)),
            done => done,
        }
    }
}

struct AttemptProgress {
    attempt: Arc<Attempt>,
    reach: Arc<ProgressMark>,
    /// The latest refusal, while other addresses of the origin are tried.
    refusal: Lock<Option<Error>>,
    down: DownList,
    proxy: Proxy,
    /// The proxy for an event.
    place: ProxyRoute,
    target: Target,
    /// The proxy is asked for a tunnel to `target`, and not to forward.
    tunnel: AtomicBool,
    reader: Reader,
    /// Since the proxy was dialled.
    wait: Lock<Option<Wait>>,
    /// Whether it has answered since then. That is news for others on every connection,
    /// where `reach` is about all of the attempt.
    heard: AtomicBool,
}

impl AttemptProgress {
    fn new(
        attempt: Arc<Attempt>,
        down: DownList,
        proxy: Proxy,
        place: ProxyRoute,
        target: Target,
        reader: Reader,
    ) -> Self {
        Self {
            attempt,
            reach: Arc::default(),
            refusal: Lock::default(),
            down,
            proxy,
            place,
            target,
            tunnel: AtomicBool::new(false),
            reader,
            wait: Lock::default(),
            heard: AtomicBool::new(false),
        }
    }
    fn asked_for_tunnel(&self) -> bool {
        self.tunnel.load(Relaxed)
    }
    /// Bytes came from the proxy, or its TLS is there.
    fn answered(&self) {
        self.reach.advance(Reach::Answered);
        if self.heard.swap(true, Relaxed) {
            return;
        }
        self.no_longer_down();
        if self.asked_for_tunnel() {
            self.down.answered_for(&self.target, &self.proxy);
        }
    }
    /// The proxy itself is there. That alone does not say that it answers for the target.
    fn no_longer_down(&self) {
        if self.down.answered(&self.proxy) {
            report!(Event::ProxyAnsweredAgain { route: self.place });
        }
    }
}

impl Error {
    /// `phase` is what the attempt was waiting on when it failed. It counts
    /// only for a timeout: every other error names its own cause.
    fn local_timeout(&self, phase: Phase) -> bool {
        matches!(self, Error::Timeout { .. }) && phase == Phase::Local
    }

    /// `waited` counts only for a timeout too: [`Attempt::judge`]. A proxy that closes
    /// without a word after it was asked for a target is not held to be silent, however
    /// long that took: it can be its way to refuse this one.
    fn evidence(&self, reach: Reach, phase: Phase, waited: Duration) -> Evidence {
        let no_route = matches!(
            self,
            Error::Dial {
                source: DialError::NoRoute(_),
                ..
            }
        );
        if !self.unreachable() || no_route {
            return Evidence::Nothing;
        }
        let timeout = matches!(self, Error::Timeout { .. });
        match reach {
            Reach::Dialing | Reach::TlsAnswered if !timeout => Evidence::Failed,
            _ if !timeout || phase != Phase::Network => Evidence::Nothing,
            Reach::Dialing | Reach::TlsAnswered => Evidence::Silent(waited),
            Reach::ProxyReady => Evidence::Unanswered(waited),
            Reach::NotStarted | Reach::Answered => Evidence::Nothing,
        }
    }

    /// Whether the next route may be tried after this. `refused` if the proxy has refused
    /// another address of the origin.
    fn leaves_next(&self, reach: Reach, refused: bool, phase: Phase) -> bool {
        self.unreachable()
            && !refused
            && !self.local_timeout(phase)
            && !matches!(reach, Reach::TlsAnswered | Reach::Answered)
    }
    fn fallback(self, reach: Reach, refusal: Option<Error>, phase: Phase) -> Failure {
        if self.leaves_next(reach, refusal.is_some(), phase) {
            return Failure::Retry(self);
        }
        // A refusal is worth more than the silence after it.
        let refusal = refusal.filter(|_| self.unreachable());
        Failure::Final(refusal.unwrap_or(self))
    }
}

impl ProxyConnector {
    /// The one of this process, for the proxy settings of the environment and the system
    /// ([`Resolver::default`]). Every call gives a clone of the same connector, so what one
    /// part of the program learns of a refused login or of a proxy that is down holds for
    /// all of them. It trusts the roots that are compiled in, see [`TlsPolicy::default`].
    ///
    /// The environment is read by the first call, and never again. The settings of the
    /// system are read again as they age.
    ///
    /// [`Self::clear_refusals`] is for the whole process here. Whoever wants to be the
    /// only one to decide about that makes one connector with [`Self::new`] and
    /// hands out clones of it.
    pub fn shared() -> Self {
        static SHARED: LazyLock<ProxyConnector> =
            LazyLock::new(|| ProxyConnector::new(Resolver::default()));
        SHARED.clone()
    }

    /// The same as [`Self::shared`], with the trust of this machine for proxies, origins and
    /// the servers of PAC scripts alike, see [`Trust::system`](straumr_tls::tls::Trust::system).
    /// It has the settings in common with that one, and the scripts that this crate fetches for
    /// itself.
    ///
    /// Where the trust is a bundle of roots, this reads it, and fails if there is none. The
    /// first bundle that could be read is kept for the process. After a failure the next call
    /// tries again. To read it again, keeping what is known of the proxies:
    ///
    /// ```no_run
    /// use straumr_proxy::{ProxyConnector, TlsPolicy, straumr_tls::{SystemTrust, tls::Trust}};
    ///
    /// # fn main() -> std::io::Result<()> {
    /// let trust = TlsPolicy::with_trust(Trust::system(&SystemTrust::new()?));
    /// let proxies = ProxyConnector::shared().with_tls(trust);
    /// # let _ = proxies;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// With the `pac` feature, `with_pac_tls` does the same for the servers of scripts.
    #[cfg(feature = "system-trust")]
    pub fn shared_system() -> io::Result<Self> {
        /// The resolver too, or every call would begin without the scripts.
        static TRUST: OnceLock<(TlsPolicy, Resolver)> = OnceLock::new();
        // First, so that the environment is that of the first call even if this fails.
        let shared = Self::shared();
        let (trust, resolver) = if let Some(trust) = TRUST.get() {
            trust
        } else {
            // Nobody waits for this. If several read it, all use what the first one got.
            let read = straumr_tls::SystemTrust::new()?; // machine trust
            TRUST.get_or_init(|| {
                let trust = TlsPolicy::with_trust(straumr_tls::tls::Trust::system(&read));
                #[cfg(feature = "pac")]
                let resolver = shared.resolver.trusting(trust.clone());
                #[cfg(not(feature = "pac"))]
                let resolver = shared.resolver.clone();
                (trust, resolver)
            })
        };
        Ok(Self {
            resolver: resolver.clone(),
            ..shared.with_tls(trust.clone())
        })
    }

    /// One with a memory of its own. Make it once, and hand out clones: see
    /// [`ProxyConnector`]. On the clock that the resolver was given, if any.
    pub fn new(resolver: Resolver) -> Self {
        let lists = Arc::clone(resolver.clock());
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
    pub fn new_with_clock(resolver: Resolver, clock: Arc<dyn Clock>) -> Self {
        Self::on(resolver, Arc::clone(&clock), Some(clock))
    }

    fn on(resolver: Resolver, lists: Arc<dyn Clock>, clock: Option<Arc<dyn Clock>>) -> Self {
        Self {
            clock,
            resolver,
            entropy: Arc::new(straumr_crypto::rng::OsRng),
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
            network: Arc::new(SystemNetwork),
            shared: Shared::new(lists),
            overrides: Overrides::default(),
        }
    }
    /// Make every lookup and every connection of this connector through `network`, also
    /// under an `HttpConnector`. See [`Network`] for what that
    /// covers. What is known of refused logins and of proxies that are down begins anew,
    /// since it was found out on another network. The resolver stays the same.
    ///
    /// Under [`Self::connect_blocking`] only the sockets of [`SystemNetwork`] will do.
    pub fn with_network(mut self, network: Arc<dyn Network>) -> Self {
        self.overrides.network = true;
        self.network = network;
        self.shared = Shared::new(Arc::clone(&self.shared.clock));
        self
    }
    /// Supplies entropy for tunnel and forwarding Digest authentication.
    pub fn with_entropy(mut self, entropy: Arc<dyn straumr_crypto::rng::EntropySource>) -> Self {
        self.overrides.entropy = true;
        self.entropy = entropy;
        self
    }

    /// For everything from the lookup to the open stream, 9 seconds by
    /// default. Routes share the time remaining under this and the HTTP deadline: each has
    /// an equal part of it before the next begins, and goes on beside that one.
    /// `Duration::MAX` turns it off. If nothing else limits the attempt either,
    /// a route that never answers and never fails is waited for without end,
    /// and the routes after it are not tried.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
    /// Idle time before TCP probes the peer, 60 seconds by default. `None` and
    /// [`Duration::MAX`] leave it to the system. Any other time is rounded and
    /// capped as in `Config::tcp_keepalive` of straumr-http.
    /// An HTTP client's own setting takes precedence.
    pub fn with_keepalive(mut self, keepalive: Option<Duration>) -> Self {
        self.keepalive = keepalive;
        self
    }
    /// Limits for each tunnel handshake, including any reconnections.
    /// See [`Limits::new`]. Forwarded HTTP responses use the client's limits.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }
    /// How long a proxy that did not answer is moved behind other proxies. One that is
    /// silent counts as that after 1.5 seconds, whoever's limit ended the wait. Shorter
    /// waits add up to that for similar or smaller budgets per route, measured
    /// just after route lookup, before any wait for a login.
    ///
    /// An `http`, `socks4` or `socks4a` proxy that was connected is there and is not moved
    /// for being silent then. If another proxy opens a tunnel to the same target in less time,
    /// that is remembered for as long, and that one is preferred for this target.
    pub fn with_down_ttl(mut self, ttl: Duration) -> Self {
        self.down_ttl = ttl;
        self
    }

    /// How many addresses of an origin a `socks5` proxy is asked for, 4 by default. It is asked
    /// for the next one after a reply that it could not get to the last. If it refuses an
    /// address type, further addresses of that family are skipped and do not count.
    /// A `socks4` proxy is asked for the first IPv4 address alone, since its reply does
    /// not say why it refused.
    pub fn with_socks_addresses(mut self, addresses: std::num::NonZeroUsize) -> Self {
        self.socks_addresses = addresses.get();
        self
    }

    /// Maximum wait after attempts with a password that is not known to work and
    /// received no verdict.
    pub fn with_login_backoff(mut self, maximum: Duration) -> Self {
        self.login_backoff = maximum;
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
        self.overrides.proxy_tls = true;
        self.proxy_tls = policy;
        self
    }
    /// How the origin of an HTTPS request is authenticated.
    pub fn with_origin_tls(mut self, policy: TlsPolicy) -> Self {
        self.overrides.origin_tls = true;
        self.origin_tls = policy;
        self
    }
    /// How the servers of PAC scripts are authenticated: [`Resolver::with_pac_tls`] for the
    /// resolver of this connector, which keeps what it knows of logins and of proxies that are
    /// down. [`Self::with_tls`] says nothing about them.
    #[cfg(feature = "pac")]
    pub fn with_pac_tls(mut self, policy: TlsPolicy) -> Self {
        self.resolver = self.resolver.with_pac_tls(policy);
        self
    }
    /// Negotiate and NTLM logins.
    pub fn with_login(mut self, provider: Arc<dyn LoginProvider>) -> Self {
        self.provider = Some(provider);
        self
    }
    /// Called once with every error that `connect` and its variants return. Under an
    /// HTTP client those are the errors of its dials, and the refusal of a forwarded
    /// request, even one that reaches the caller as a response.
    ///
    /// This includes connect timeouts detected by the connector. The HTTP
    /// request's total timeout can cancel it before it has an error to report. A
    /// route that was given up for another is told of only in
    /// [`ConnectError::others`], or by [`Tunnel::earlier`] if the other worked. That can
    /// be a proxy that refused the login.
    pub fn on_failure(
        mut self,
        observer: impl Fn(&Target, &ConnectError) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }
    pub fn resolver(&self) -> &Resolver {
        &self.resolver
    }
    /// Inspect the resolver snapshot and connector limits without I/O.
    pub fn validate(&self) -> Vec<crate::ConfigIssue> {
        self.check_timeout(self.resolver.validate())
    }
    /// Also check one system settings snapshot. May block and run helpers.
    pub fn validate_with_settings(&self) -> Vec<crate::ConfigIssue> {
        self.check_timeout(self.resolver.validate_with_settings())
    }
    fn check_timeout(&self, mut issues: Vec<crate::ConfigIssue>) -> Vec<crate::ConfigIssue> {
        if self.timeout.is_zero() {
            issues.push(crate::ConfigIssue::ZeroTimeout("timeout"));
        }
        issues
    }

    /// Allow refused credentials to be sent again, after the user has dealt
    /// with the problem. Attempts holding old entries cannot undo this. That a proxy
    /// asked for Digest is forgotten with them, so that Basic can go out again.
    ///
    /// This is for every clone, and with [`Self::shared`] for the whole process.
    pub fn clear_refusals(&self) {
        self.shared.logins.clear();
    }
    /// How many logins are blocked by refusal or exhausted Digest renewal.
    /// A live count across clones. Active or delayed logins can also pin slots.
    pub fn refusal_count(&self) -> usize {
        self.shared.logins.refusal_count()
    }
    /// Forget only this blocked address and credential pair across all clones.
    /// This permits Basic again. Attempts holding the old entry keep it.
    pub fn clear_refusal(&self, proxy: &Proxy) -> bool {
        self.shared.logins.clear_refusal(proxy)
    }

    /// Fail if [`Self::connect`] would end with a proxy that has refused the credentials
    /// before, by what is known of the routes for this target. Nothing is sent, and only the
    /// routes are looked up: a proxy can also fail before its login matters. A later connection
    /// looks its route up again and checks for itself. If a `LoginProvider` logs in
    /// as somebody else there, only the proxy can say whether they are needed, and
    /// this does not fail. An HTTP client can have less time than this connector, and
    /// then other proxies count as down for it. That the time is up is no failure here.
    pub async fn check(&self, target: &Target) -> std::result::Result<(), ConnectError> {
        let clock = self.clock.clone();
        let clock = clock.unwrap_or_else(|| Driver::Blocking.clock());
        let end = Cutoff::after(clock, self.timeout);
        let lookup = self.resolver.lookup_async(target).await;
        let routes = lookup.map_err(ConnectError::without_route)?;
        let reader = self.reader(end.left(), &routes);
        let tunnels = Tunnels {
            to: target,
            through: &vec![true; routes.len()],
        };
        let order = self.shared.down.order(&routes, &tunnels, reader);
        let mut refused = None;
        for i in order {
            // As in `open`, a refusal leaves those that come before in the list.
            if refused.is_some_and(|last| i > last) {
                continue;
            }
            match &routes[i] {
                Route::Proxy(p)
                    if self.shared.logins.refused(p)
                        && crate::auth::provider_for(p, self.provider.clone())
                            .is_none_or(|selected| selected.configured) =>
                {
                    refused = Some(i);
                }
                _ => return Ok(()),
            }
        }
        let Some(refused) = refused else {
            return Ok(());
        };
        let error = Error::AuthenticationRejected { remembered: true };
        let route = RouteTaken::from(&routes[refused]);
        Err(ConnectError::new(error, Some(route), Arc::default()))
    }

    /// `left` is for all of `routes`.
    fn reader(&self, left: Duration, routes: &[Route]) -> Reader {
        let count = u32::try_from(routes.len()).unwrap_or(u32::MAX).max(1);
        Reader {
            ttl: self.down_ttl,
            share: left / count,
        }
    }

    /// Open a stream to the target on async-io sockets. It works under any
    /// executor. TLS to the origin is up to the caller.
    pub async fn connect(&self, target: &Target) -> std::result::Result<Tunnel, ConnectError> {
        self.tunnel(target, Driver::Blocking, false).await
    }
    /// The same on sockets of the tokio runtime this is called in.
    #[cfg(feature = "tokio")]
    pub async fn connect_tokio(
        &self,
        target: &Target,
    ) -> std::result::Result<Tunnel, ConnectError> {
        self.tunnel(target, Driver::Tokio, false).await
    }
    async fn tunnel(
        &self,
        target: &Target,
        driver: Driver,
        needs_socket: bool,
    ) -> Connected<Tunnel> {
        let clock = self.clock.clone().unwrap_or_else(|| driver.clock());
        let plan = Plan {
            end: Cutoff::after(clock, self.timeout),
            limit: TimeLimit::Connector,
            shared_out: false,
            mode: Mode::Tunnel,
        };
        let means = Means {
            driver,
            context: DialContext::new(DialOptions {
                keepalive: self.keepalive,
                ..DialOptions::default()
            }),
            needs_socket,
        };
        let opened = self.open(target, None, means, plan);
        self.report(target, opened.await.map(|(t, _)| t))
    }
    /// The same for blocking code. The socket has no timeouts set. Fails with
    /// [`UnsupportedFeature::BlockingStream`](crate::UnsupportedFeature::BlockingStream) if a
    /// [`Network`] has given a stream of its own, which is told nothing.
    pub fn connect_blocking(
        &self,
        target: &Target,
    ) -> std::result::Result<BlockingTunnel, ConnectError> {
        let tunnel = future::block_on(self.tunnel(target, Driver::Blocking, true))?;
        let way = tunnel.way.clone();
        let blocking = tunnel.into_blocking();
        self.report(target, blocking.map_err(|e| way.failed(Error::Io(e))))
    }

    pub(crate) fn report<T>(&self, target: &Target, result: Connected<T>) -> Connected<T> {
        if let (Err(e), Some(observer)) = (&result, &self.observer) {
            observer(target, e);
        }
        result
    }
    /// What is wrong with a TLS policy, as far as that shows without a target. That for
    /// proxies counts only if one with TLS is known already.
    #[cfg(feature = "http-connector")]
    pub(crate) fn check_policies(&self) -> Result<()> {
        self.origin_tls.check().map_err(Error::OriginTlsSetup)?;
        if self.resolver.names_https_proxy() {
            self.proxy_tls.check().map_err(Error::ProxyTlsSetup)?;
        }
        Ok(())
    }
    /// The time under a deadline from outside, and whose limit it is.
    #[cfg(feature = "http-connector")]
    pub(crate) fn within(&self, outer: &Cutoff) -> (Cutoff, TimeLimit) {
        let (end, first) = outer.cap(self.timeout);
        let limit = match first {
            straumr_time::Limit::Added => TimeLimit::Connector,
            straumr_time::Limit::Outer => TimeLimit::Caller,
        };
        (end, limit)
    }
    /// `address` replaces the resolved address of the origin. A proxy is
    /// asked for that address then.
    ///
    /// The first route that opens or fails for good decides. Which one is asked first is up to the resolver
    /// and to what is remembered of proxies, and that can be wrong. So it is only a
    /// preference: a route that opens the connection is used, and one that fails for good
    /// ends the search for those behind it in the resolver's order alone. Whichever comes
    /// before it there and was not asked still is. Otherwise a proxy that was silent once
    /// would leave its targets to another one that refuses them, until it is forgotten.
    ///
    /// The time that is left is shared out in the order of the attempts, see [`Search`], and
    /// a login that one of them has spent stays spent. Neither is made up for.
    pub(crate) async fn open(
        &self,
        target: &Target,
        address: Option<SocketAddr>,
        means: Means,
        plan: Plan,
    ) -> Connected<Opened> {
        let lookup = self.resolver.lookup_async(target);
        // A late poll of the lookup could start more work. Only Attempt::run
        // needs a final poll to learn whether a proxy answered.
        let late = plan.timeout(ConnectStep::Routes);
        let routes = plan.end.race(lookup, late).await;
        let routes = routes.map_err(|e| selection_failure(e, None))?;
        let asked = match address {
            Some(a) => target
                .at_address(a)
                .map_err(|e| selection_failure(e, None))?,
            None => target.clone(),
        };
        let down = &self.shared.down;
        // A login provider is the application's, so it is asked only if that can matter. It
        // can say something else later. So this is good for the order alone, and what is
        // learned goes by what a proxy was asked for in the end.
        let reader = self.reader(plan.end.left(), &routes);
        let ordered = down.has_winners(&asked, reader);
        let through = routes.iter().map(|route| match route {
            Route::Proxy(proxy) if ordered => plan.mode.tunnels(proxy, || {
                crate::auth::provider_for(proxy, self.provider.clone()).is_some()
            }),
            _ => false,
        });
        let tunnels = Tunnels {
            to: &asked,
            through: &through.collect::<Vec<_>>(),
        };
        let order = down.order(&routes, &tunnels, reader);
        let routes = (&*routes, order);
        let search = Search::new(self, &asked, &means, &plan, reader, routes);
        search.run().await
    }

    async fn direct(
        &self,
        attempt: &Arc<Attempt>,
        target: &Target,
        means: &Means,
    ) -> Result<Reached> {
        let peer = (&*target.host(), target.port);
        let network = self.network.as_ref();
        let stream = attempt.dial(network, DialTarget::Origin, peer, means);
        Ok((Unclaimed::new(Inner::Plain(stream.await?)), None))
    }

    /// `attempt` is what asks, if others can poll it while it has the turn.
    pub(crate) async fn admit(
        &self,
        proxy: &Proxy,
        attempt: Option<Weak<dyn Helped>>,
    ) -> Result<Option<Permit>> {
        let logins = &self.shared.logins;
        logins.admit(proxy, self.login_backoff, attempt).await
    }
    /// Until a login could have its turn, which it does not take.
    pub(crate) async fn login_is_free(&self, proxy: &Proxy) -> Result<()> {
        self.shared.logins.free(proxy).await
    }

    async fn via_proxy(
        &self,
        means: &Means,
        mode: Mode,
        seen: &AttemptProgress,
        own: Weak<dyn Helped>,
    ) -> Result<Reached> {
        let attempt = Arc::clone(&seen.attempt);
        let (proxy, target) = (&seen.proxy, &seen.target);
        let admit = || self.admit(proxy, Some(Weak::clone(&own)));
        attempt.start(ConnectStep::Login)?;
        let provider = crate::auth::provider_for(proxy, self.provider.clone());
        if let Some(forward) = mode.prepare(self, proxy, provider.as_ref()).await? {
            let io = self.reach(means, seen).await?;
            return Ok((io, Some(forward)));
        }
        seen.tunnel.store(true, Relaxed);
        // As the handshake sends it: a mapped address goes out as the IPv4 one it stands for.
        let is_v4 = |a: &SocketAddr| a.ip().to_canonical().is_ipv4();
        let mut addresses = Vec::new().into_iter();
        let mut current = if proxy.scheme.resolves_locally() && target.ip().is_none() {
            let peer = (&*bare(&target.host), target.port);
            addresses = attempt
                .lookup(self.network.as_ref(), DialTarget::Origin, peer, true, means)
                .await?
                .into_iter();
            attempt.start(ConnectStep::Login)?;
            let address = if proxy.scheme == crate::Scheme::Socks4 {
                addresses.find(is_v4).ok_or(Error::Unsupported(
                    crate::UnsupportedFeature::Ipv6ThroughSocks4,
                ))?
            } else {
                addresses
                    .next()
                    .ok_or(Error::Internal(crate::Invariant::EmptyPlan))?
            };
            target.at_address(address)?
        } else {
            target.clone()
        };
        // A provider that logs in as somebody else needs none, unless the proxy wants
        // something that only the credentials can answer.
        let mut permit = if provider.as_ref().is_some_and(|s| !s.configured) {
            None
        } else {
            admit().await?
        };
        let nonces = match &permit {
            Some(permit) => permit.nonces(),
            None => self.shared.logins.nonces(proxy),
        };
        let mut tried = 1;
        let mut rejected_v4 = None;
        loop {
            // Before the request is made: that can use up a Digest nonce count.
            attempt.start(ConnectStep::Login)?;
            // The connection before gave up its turn, and the proxy can ask this one
            // for the password.
            if tried > 1 && permit.as_ref().is_some_and(|p| !p.has_turn()) {
                permit = admit().await?;
                attempt.start(ConnectStep::Login)?;
            }
            let mut handshake = Handshake::selected(
                proxy,
                &current,
                self.limits,
                provider.clone(),
                Arc::clone(&self.entropy),
                Arc::clone(&nonces),
            )?;
            let result = loop {
                let mut tunnel = self.reach(means, seen).await?;
                let io = tunnel.get_mut();
                match negotiate(io, &mut handshake, seen, &mut permit, admit).await {
                    Ok(Progress::Open) => break Ok(tunnel),
                    Ok(Progress::Reconnect) => handshake.reconnected(),
                    Err(e) => break Err(e),
                }
            };
            // Version 4 has one refusal for everything, which says too little.
            let Err(Error::Socks(reply @ SocksReply::V5(code))) = result else {
                return result.map(|io| (io, None));
            };
            match code {
                Socks5Reply::NetworkUnreachable
                | Socks5Reply::HostUnreachable
                | Socks5Reply::ConnectionRefused
                | Socks5Reply::TtlExpired => {}
                // Only two families. A second such refusal rules out both.
                Socks5Reply::AddressTypeUnsupported if rejected_v4.is_none() => {
                    rejected_v4 = current.ip().map(|ip| ip.is_ipv4());
                }
                _ => return Err(Error::Socks(reply)),
            }
            *seen.refusal.lock() = Some(Error::Socks(reply));
            if tried == self.socks_addresses {
                return Err(Error::Socks(reply));
            }
            let Some(next) = addresses.find(|a| Some(is_v4(a)) != rejected_v4) else {
                return Err(Error::Socks(reply));
            };
            tried += 1;
            current = target.at_address(next)?;
        }
    }
    /// A stream to the proxy itself.
    async fn reach(&self, means: &Means, seen: &AttemptProgress) -> Result<Unclaimed<Inner>> {
        let proxy = &seen.proxy;
        let host = bare(&proxy.host);
        let offer: &[&[u8]] = &[straumr_tls::ALPN_HTTP_11];
        // Built before the proxy is dialled, so a TLS setting that cannot be
        // used (roots that fail to load, a failing factory) reaches nobody
        // and is final.
        let attempt = Arc::clone(&seen.attempt);
        let session = if proxy.scheme == crate::Scheme::Https {
            attempt.start(ConnectStep::ProxyTls)?;
            let session = self.proxy_tls.client(&host, offer).await;
            Some(session.map_err(Error::ProxyTlsSetup)?)
        } else {
            None
        };
        attempt.start(ConnectStep::Dial(DialTarget::Proxy, DialStep::Lookup))?;
        // Not when the attempt began: many can have waited one after the other for a turn
        // with the login, and what one found out counts for the next.
        let wait = seen.down.before(proxy, seen.reader.share);
        // That of the last connection ends outside of the lock, since it takes another one.
        let last = seen.wait.lock().replace(wait);
        drop(last);
        seen.heard.store(false, Relaxed);
        seen.reach.advance(Reach::Dialing);
        let (network, peer) = (self.network.as_ref(), (&*host, proxy.port));
        let socket = attempt
            .dial(network, DialTarget::Proxy, peer, means)
            .await?;
        let Some(session) = session else {
            // The greeting of SOCKS 5 names no target, so who is silent on that is silent
            // to everybody. With the others there is nothing to tell a proxy by between
            // its connection and its answer for a target.
            if !matches!(proxy.scheme, crate::Scheme::Socks5 | crate::Scheme::Socks5h) {
                seen.reach.advance(Reach::ProxyReady);
                seen.no_longer_down();
            }
            return Ok(Unclaimed::new(Inner::Plain(socket)));
        };
        attempt.start(ConnectStep::ProxyTls)?;
        let socket = Heard {
            socket,
            first_byte: Some(Arc::clone(&seen.reach)),
            handshake: Some(Arc::clone(&seen.attempt)),
        };
        match session.open(socket).await {
            Ok(mut tls) => {
                tls.get_mut().handshake = None;
                seen.answered();
                Ok(Unclaimed::new(Inner::Tls(Box::new(tls))))
            }
            Err(source) => Err(Error::ProxyTls {
                fault: fault(&source),
                source,
            }),
        }
    }
}

/// Drive this leg until the tunnel opens or the proxy asks for a fresh connection.
/// `admit` gets a permit if the login turns out to need one that is not there.
async fn negotiate<F: Future<Output = Result<Option<Permit>>>>(
    io: &mut Inner,
    handshake: &mut Handshake,
    seen: &AttemptProgress,
    permit: &mut Option<Permit>,
    admit: impl FnOnce() -> F,
) -> Result<Progress> {
    let mut started = false;
    let mut admission = std::pin::pin!(async { admit().await });
    let mut asked = permit.is_some();
    std::future::poll_fn(|cx| {
        let mut leg = Leg {
            io: &mut *io,
            cx,
            attempt: &seen.attempt,
            seen,
            permit: &mut *permit,
            admission: admission.as_mut(),
            asked: &mut asked,
            started: &mut started,
        };
        poll_drive(handshake, &mut leg)
    })
    .await
}

struct Leg<'a, 'c, F> {
    io: &'a mut Inner,
    cx: &'a mut Context<'c>,
    attempt: &'a Attempt,
    seen: &'a AttemptProgress,
    permit: &'a mut Option<Permit>,
    admission: Pin<&'a mut F>,
    /// Whether that was waited for already, or is not needed.
    asked: &'a mut bool,
    /// Whether the message to write was begun.
    started: &'a mut bool,
}
/// Only the stream's own errors are of the proxy's TLS. An error of a login
/// provider can look the same and is about something else. No kind asks for a
/// second try: what waits here is pending, so an error is the stream's end.
fn broken(over_tls: bool) -> impl Fn(io::Error) -> Error {
    move |error| match straumr_tls::tls::Error::of(&error) {
        // An end that is only not announced is that of the connection.
        Some(tls) if over_tls && *tls != straumr_tls::tls::Error::Truncated => Error::ProxyTls {
            source: error,
            fault: crate::ProxyTlsFault::Handshake,
        },
        _ => Error::Io(error),
    }
}
impl<F: Future<Output = Result<Option<Permit>>>> Line for Leg<'_, '_, F> {
    fn write(&mut self, bytes: &[u8], credentials: bool) -> Poll<Result<usize>> {
        if std::mem::replace(self.started, true) {
            self.attempt.go_on()?;
        } else {
            self.attempt.start_message()?;
        }
        let broken = broken(self.io.is_tls());
        let (io, cx) = (&mut *self.io, &mut *self.cx);
        let write = || Pin::new(io).poll_write(cx, bytes).map_err(broken);
        match self.permit {
            Some(permit) if credentials => permit.poll_send(write),
            _ => write(),
        }
    }
    fn flush(&mut self) -> Poll<Result<()>> {
        // TLS can still hold the message, which goes out with this.
        self.attempt.go_on()?;
        let broken = broken(self.io.is_tls());
        Pin::new(&mut *self.io).poll_flush(self.cx).map_err(broken)
    }
    fn read(&mut self, buf: &mut [u8]) -> Poll<Result<usize>> {
        let broken = broken(self.io.is_tls());
        Pin::new(&mut *self.io)
            .poll_read(self.cx, buf)
            .map_err(broken)
    }
    fn before_login(&mut self, handshake: &mut Handshake) -> Poll<Result<()>> {
        self.attempt.start(ConnectStep::Login)?;
        if handshake.needs_credentials() {
            if !*self.asked {
                *self.permit = std::task::ready!(self.admission.as_mut().poll(self.cx))?;
                *self.asked = true;
                if let Some(permit) = self.permit {
                    handshake.share(permit.nonces());
                }
                // That can have taken a while.
                self.attempt.start(ConnectStep::Login)?;
            }
            if let Some(permit) = self.permit {
                permit.check()?;
            }
        }
        Poll::Ready(Ok(()))
    }
    fn heard(&mut self, handshake: &mut Handshake, settled: bool) -> Result<()> {
        *self.started = false;
        self.seen.answered();
        // Before anything else can fail or wait: other attempts have to know.
        if let Some(permit) = self.permit {
            if settled {
                permit.answered();
            }
            if let Some(news) = handshake.news() {
                permit.record(news);
            }
            // Only the origin is waited for now. Without a password there is no
            // verdict that would end the turn.
            if handshake.past_login() {
                permit.pass_turn();
            }
        }
        // For the rest of a reply it is the proxy that is waited for again.
        let resumed = matches!(handshake.step(), crate::Step::Receive(_));
        if resumed {
            if self.attempt.step() == ConnectStep::Login {
                self.attempt.start_message()?;
            } else {
                // One last poll can finish an outstanding read, but a
                // continuously readable stream must not outrun the timer.
                self.attempt.go_on()?;
            }
        }
        Ok(())
    }
}

/// An error the proxy socket returned during the TLS handshake.
struct Wire(io::Error);
impl fmt::Debug for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        straumr_http::SafeDebug(&self.0).fmt(f)
    }
}
impl fmt::Display for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the connection under TLS failed")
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
    socket: NetworkStream,
    first_byte: Option<Arc<ProgressMark>>,
    /// Set until the handshake ends.
    handshake: Option<Arc<Attempt>>,
}
impl Heard {
    /// A handshake is polled once more after its time is up, to see whether the
    /// proxy has answered, but sends nothing more. The timer that ended it is
    /// polled next, so nobody has to be woken.
    fn is_late(&self) -> bool {
        self.handshake.as_ref().is_some_and(|a| a.is_late())
    }
    fn observe<T>(&self, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        let Some(attempt) = &self.handshake else {
            return poll;
        };
        match poll {
            Poll::Pending => {
                attempt.network();
                Poll::Pending
            }
            // Never `Interrupted`, which a `NetworkStream` keeps to itself.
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
        if this.is_late() {
            return Poll::Pending;
        }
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
        // A stream can still hold what it took.
        if this.is_late() {
            return Poll::Pending;
        }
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
    Plain(NetworkStream),
    Tls(Box<TlsStream<Heard>>),
}
/// An open stream to a target, direct or through a proxy. It implements the
/// futures-io traits, and those of tokio with the `tokio` feature.
pub struct Tunnel {
    inner: Inner,
    way: Way,
}
impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tunnel(..)")
    }
}
impl Inner {
    /// Whether TLS with the proxy is what its errors come from.
    fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }
}
/// TLS with the proxy sends its `close_notify`, for which RFC 8446 section 6.1 asks. Without
/// TLS there is nothing to say that the end of the connection does not.
impl Leave for Inner {
    fn leave(self) {
        let Self::Tls(tls) = self else { return };
        // This leaves the driver behind, whose close would wake the task that last waited for
        // the proxy. It fails after a failure in either direction, and while the transport has
        // still to take or flush something. That can be a part of a request with a password,
        // which nobody may send any more.
        let Ok((mut heard, mut session, _)) = tls.into_parts() else {
            return;
        };
        if session.close().is_err() {
            return;
        }
        // Nothing, if the proxy had its answer to a `close_notify` before.
        let goodbye = session.pop();
        if !goodbye.is_empty() {
            last_words(&mut heard.socket, &goodbye);
        }
    }
}
#[cfg(feature = "http-connector")]
impl Leave for Tunnel {
    fn leave(self) {
        self.inner.leave();
    }
}
impl Tunnel {
    #[cfg(feature = "http-connector")]
    pub(crate) fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
    #[cfg(feature = "http-connector")]
    pub(crate) fn way(&self) -> &Way {
        &self.way
    }
    /// The route it goes.
    pub fn route(&self) -> &RouteTaken {
        &self.way.route
    }
    /// The routes that had failed when that one opened, in the order in which they were
    /// tried. One that was silent for its part of the time is among them.
    pub fn earlier(&self) -> &[FailedRoute] {
        &self.way.others
    }
    /// Hand an idle stream to blocking code. One that a [`Network`] made of anything but a
    /// socket gives `ErrorKind::Unsupported`.
    pub fn into_blocking(self) -> io::Result<BlockingTunnel> {
        let way = self.way;
        let stream = match self.inner {
            Inner::Plain(socket) => Blocking::Tcp(TimedSocket::new(socket.into_std()?)?),
            Inner::Tls(tls) => {
                let (socket, conn, rest) = tls.into_parts()?;
                Blocking::Tls {
                    stream: Box::new(straumr_tls::TlsStream::new(
                        TimedSocket::new(socket.socket.into_std()?)?,
                        conn,
                    )?),
                    rest: io::Cursor::new(rest),
                }
            }
        };
        Ok(BlockingTunnel { stream, way })
    }
}
impl AsyncRead for Inner {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for Inner {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_close(cx),
            Self::Tls(s) => Pin::new(s).poll_close(cx),
        }
    }
}
impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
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
    Tcp(TimedSocket),
    Tls {
        stream: Box<straumr_tls::TlsStream<TimedSocket>>,
        /// Tunnel bytes that were decrypted along with the proxy's reply.
        rest: io::Cursor<Vec<u8>>,
    },
}
/// A `Tunnel` for blocking code.
///
/// Its timeouts are off at first. They are those of a [`TimedSocket`]: one read or write
/// of the socket waits no longer, whatever signals come, says
/// [`WouldBlock`](io::ErrorKind::WouldBlock) then and can be made again. A connection that
/// the system has given up is `ConnectionAborted`.
pub struct BlockingTunnel {
    stream: Blocking,
    way: Way,
}
impl fmt::Debug for BlockingTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlockingTunnel(..)")
    }
}
impl BlockingTunnel {
    /// The route it goes.
    pub fn route(&self) -> &RouteTaken {
        &self.way.route
    }
    /// The routes that had failed when that one opened, in the order in which they were
    /// tried. One that was silent for its part of the time is among them.
    pub fn earlier(&self) -> &[FailedRoute] {
        &self.way.others
    }
    /// See [`TimedSocket::set_read_timeout`].
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.timed().set_read_timeout(timeout);
    }
    /// See [`TimedSocket::set_write_timeout`].
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.timed().set_write_timeout(timeout);
    }
    fn timed(&mut self) -> &mut TimedSocket {
        match &mut self.stream {
            Blocking::Tcp(s) => s,
            Blocking::Tls { stream, .. } => stream.get_mut(),
        }
    }
    /// The TCP socket below any TLS.
    pub fn socket(&self) -> &TimedSocket {
        match &self.stream {
            Blocking::Tcp(s) => s,
            Blocking::Tls { stream, .. } => stream.get_ref(),
        }
    }
    /// The plain socket, unless TLS to the proxy wraps it.
    pub fn into_tcp(self) -> std::result::Result<TimedSocket, Self> {
        match self.stream {
            Blocking::Tcp(s) => Ok(s),
            stream => Err(Self { stream, ..self }),
        }
    }
}

impl io::Read for BlockingTunnel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.stream {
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
        match &mut self.stream {
            Blocking::Tcp(s) => s.write(buf),
            Blocking::Tls { stream, .. } => stream.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.stream {
            Blocking::Tcp(s) => s.flush(),
            Blocking::Tls { stream, .. } => stream.flush(),
        }
    }
}

fn selection_failure(error: Error, earlier: Option<Vec<FailedRoute>>) -> ConnectError {
    use crate::PacFailureCause as Pac;
    use straumr_diagnostics::ProxyLookupFailure as Cause;
    report!(Event::ProxyLookupFailed {
        cause: match &error {
            Error::Timeout {
                limit, shared_out, ..
            } => Cause::Timeout {
                caller: *limit == TimeLimit::Caller,
                shared_out: *shared_out,
                routes_known: earlier.is_some()
            },
            Error::InvalidEnvironment(_) => Cause::InvalidEnvironment,
            Error::InvalidSystemSettings(_) => Cause::InvalidSettings,
            Error::SystemRead(_)
            | Error::SettingsProgram { .. }
            | Error::KdeSettings(_)
            | Error::MacOsSettings(_)
            | Error::WinHttpSettings(_) => Cause::SettingsRead,
            Error::MissingEngine => Cause::MissingEngine,
            Error::PacLookup { cause, .. } => match &**cause {
                Pac::Discovery(_) => Cause::PacDiscovery,
                Pac::Fetch(_) | Pac::Unreachable(_) => Cause::PacFetch,
                Pac::Native(_) => Cause::PacNative,
                Pac::Evaluate(_) => Cause::PacEvaluation,
            },
            Error::Script(_) => Cause::PacEvaluation,
            Error::Invalid(crate::InvalidInput::EmptyRouteList) => Cause::EmptyRoutes,
            Error::Invalid(_) => Cause::InvalidTarget,
            _ => Cause::Internal,
        }
    });
    ConnectError::new(error, None, Arc::new(earlier.unwrap_or_default()))
}

/// How an event names the route at `index`, for this connection.
fn place(connection: u64, routes: &[Route], index: usize) -> ProxyRoute {
    ProxyRoute {
        connection,
        index,
        count: routes.len(),
        proxy: match &routes[index] {
            Route::Direct => None,
            Route::Proxy(proxy) => Some(proxy.scheme.into()),
        },
    }
}

fn route_failure(error: &Error) -> Option<straumr_diagnostics::ProxyRouteFailure> {
    use straumr_diagnostics::ProxyRouteFailure as Cause;
    Some(match error {
        Error::Dial { target, source, .. } => match (source, target) {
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
        Error::Io(error) | Error::NotReady(error) => {
            // What the socket said, before a timeout that ended the stream got
            // another kind for whoever would go on after one.
            let error = straumr_tls::transport_error(error).unwrap_or(error);
            Cause::Io(straumr_time::ended_by(error).unwrap_or(error).kind())
        }
        Error::Timeout { .. } => Cause::Timeout,
        Error::ProxyTls { source, .. } => Cause::ProxyTls(straumr_tls::failure_cause(source)),
        Error::ProxyTlsSetup(_) => Cause::Invalid,
        Error::AuthenticationRequired
        | Error::DigestCountExhausted
        | Error::AuthenticationRejected { .. }
        | Error::LoginDenied(_)
        | Error::LoginProvider(_) => Cause::Authentication,
        Error::Refused { status } => Cause::HttpRefusal(status.as_u16()),
        Error::Socks(reply) => Cause::SocksRefusal {
            version: reply.version(),
            code: reply.code(),
        },
        Error::Closed => Cause::Closed,
        Error::Protocol(_) => Cause::Protocol,
        Error::Invalid(_) | Error::InvalidConnect(_) | Error::InvalidLimit(_) => Cause::Invalid,
        Error::Unsupported(_) => Cause::Unsupported,
        Error::LoginCapacity => Cause::LoginCapacity,
        Error::Entropy(_) => Cause::Entropy,
        Error::Misuse(_) | Error::Internal(_) => Cause::Misuse,
        // Discovery precedes the first attempt. Only the HTTP connector sets
        // up origin TLS, after the connector has selected its route.
        Error::OriginTls(_)
        | Error::OriginTlsSetup(_)
        | Error::InvalidEnvironment(_)
        | Error::InvalidSystemSettings(_)
        | Error::SettingsProgram { .. }
        | Error::KdeSettings(_)
        | Error::MacOsSettings(_)
        | Error::SystemRead(_)
        | Error::WinHttpSettings(_)
        | Error::Script(_)
        | Error::PacLookup { .. }
        | Error::MissingEngine => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timed_out() -> Error {
        Error::Timeout {
            step: ConnectStep::Handshake,
            limit: TimeLimit::Connector,
            shared_out: false,
        }
    }
    fn failed_dial(target: DialTarget, source: DialError) -> Error {
        Error::Dial {
            target,
            step: DialStep::Connect,
            source,
        }
    }
    fn proxy_dial(source: DialError) -> Error {
        failed_dial(DialTarget::Proxy, source)
    }
    fn origin_dial(source: DialError) -> Error {
        failed_dial(DialTarget::Origin, source)
    }
    fn socks(code: u8) -> Error {
        Error::Socks(SocksReply::V5(code.into()))
    }
    const REFUSED: Error = Error::AuthenticationRejected { remembered: false };
    const WAITED: Duration = Duration::from_millis(700);
    fn attempt_until(end: Cutoff) -> Attempt {
        Attempt::new(Plan {
            end,
            limit: TimeLimit::Connector,
            shared_out: false,
            mode: Mode::Tunnel,
        })
    }

    #[test]
    fn fallback_and_evidence_have_distinct_thresholds() {
        use Reach::*;
        let net = Phase::Network;
        use Evidence::{Failed, Nothing, Silent, Unanswered};
        for (reach, retry, silence, closed) in [
            (NotStarted, true, Nothing, Nothing),
            (Dialing, true, Silent(WAITED), Failed),
            (TlsAnswered, false, Silent(WAITED), Failed),
            (ProxyReady, true, Unanswered(WAITED), Nothing),
            (Answered, false, Nothing, Nothing),
        ] {
            assert_eq!(
                matches!(timed_out().fallback(reach, None, net), Failure::Retry(_)),
                retry
            );
            assert_eq!(timed_out().evidence(reach, net, WAITED), silence);
            assert_eq!(Error::Closed.evidence(reach, net, WAITED), closed);
            assert_eq!(REFUSED.evidence(reach, net, WAITED), Nothing);
            assert!(matches!(
                REFUSED.fallback(reach, None, net),
                Failure::Final(Error::AuthenticationRejected { .. })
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
                timed_out().fallback(reach, None, local),
                Failure::Final(Error::Timeout { .. })
            ));
            assert!(matches!(
                timed_out().fallback(reach, Some(socks(3)), local),
                Failure::Final(Error::Socks(reply)) if reply.code() == 3
            ));
            let evidence = timed_out().evidence(reach, local, WAITED);
            assert_eq!(evidence, Evidence::Nothing);
            assert_eq!(
                Error::Closed.evidence(reach, local, WAITED),
                Error::Closed.evidence(reach, Phase::Network, WAITED)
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
        for (dialled, retry, evidence) in [
            (DialError::Local as fn(_) -> _, false, Evidence::Nothing),
            (DialError::NoRoute, true, Evidence::Nothing),
            (DialError::Unreachable, true, Evidence::Failed),
            (DialError::Silent, true, Evidence::Failed),
        ] {
            let error = || proxy_dial(dialled(io()));
            assert_eq!(error().evidence(Reach::Dialing, net, WAITED), evidence);
            for (error, reach, expected) in [
                (error(), Reach::Dialing, retry),
                (error(), Reach::Answered, false),
                (origin_dial(dialled(io())), Reach::Dialing, retry),
            ] {
                let routed = error.fallback(reach, None, net);
                assert_eq!(matches!(routed, Failure::Retry(_)), expected);
            }
        }
        assert!(matches!(
            proxy_dial(DialError::NoRoute(io())).fallback(
                Reach::Dialing,
                Some(socks(3)),
                net
            ),
            Failure::Final(Error::Socks(reply)) if reply.code() == 3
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
            let evidence = error.evidence(Reach::Dialing, net, WAITED);
            assert_eq!(evidence == Evidence::Failed, retry);
            assert_eq!(evidence == Evidence::Nothing, !retry);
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
        let bad = io::Error::new(
            InvalidData,
            straumr_tls::tls::Error::Limit(straumr_tls::tls::TlsLimit::QuietBytes),
        );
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
            let policy = TlsPolicy::with_trust(
                straumr_tls::tls::Trust::dangerously_accept_invalid_certificates(),
            );
            let session = policy.client("proxy.example", &[]).await.unwrap();
            session.open(Late).await.unwrap_err()
        });
        let source = error;
        let error = Error::ProxyTls {
            fault: fault(&source),
            source,
        };
        let evidence = error.evidence(Reach::Dialing, Phase::Network, WAITED);
        assert_eq!(evidence, Evidence::Failed);
        let routed = error.fallback(Reach::Dialing, None, Phase::Network);
        assert!(matches!(routed, Failure::Retry(_)));
    }

    /// An address that nobody tried is no evidence, and what was found out
    /// about others before the time ran out is not all there is to know. The step
    /// it was in is kept.
    #[test]
    fn a_dial_without_time_is_a_timeout() {
        let minute = Duration::from_secs(60);
        for target in [DialTarget::Proxy, DialTarget::Origin] {
            let clock = straumr_test_support::HandClock::new();
            let attempt = attempt_until(Cutoff::after(clock.handle(), minute));
            let expected = ConnectStep::Dial(target, DialStep::Connect);
            attempt.start(expected).unwrap();
            let expired = || attempt.undialled(target, DialStep::Connect)(DialError::Expired);
            // Whoever says so while there is time left has some other trouble.
            assert!(matches!(
                expired(),
                Error::Dial {
                    source: DialError::Local(_),
                    ..
                }
            ));
            clock.advance(minute);
            assert!(matches!(expired(), Error::Timeout { step, .. } if step == expected));
        }
    }

    /// What is named is the last step that began in time, not one that could not.
    #[test]
    fn the_step_that_took_the_time_is_named() {
        let clock: Arc<dyn Clock> = Arc::new(straumr_http::SystemClock);
        let step = |error| match error {
            Error::Timeout { step, .. } => step,
            error => panic!("{error:?}"),
        };
        let mut attempt = attempt_until(Cutoff::after(Arc::clone(&clock), Duration::MAX));
        attempt.start(ConnectStep::ProxyTls).unwrap();
        attempt.plan.end = Cutoff::after(clock, Duration::ZERO);
        let lookup = ConnectStep::Dial(DialTarget::Proxy, DialStep::Lookup);
        for late in [
            attempt.start(lookup),
            attempt.start_message(),
            attempt.go_on(),
        ] {
            assert_eq!(step(late.unwrap_err()), ConnectStep::ProxyTls);
        }
        let (error, phase, _) = attempt.judge(Some(Error::Closed));
        assert_eq!((step(error), phase), (ConnectStep::ProxyTls, Phase::Local));
    }

    /// Whose failure it was, for whom looks at the diagnostics.
    #[test]
    fn a_route_failure_is_reported_by_whose_it_is() {
        use straumr_diagnostics::ProxyRouteFailure as Cause;
        let kind = io::ErrorKind::Other;
        let cause = |error: &Error| route_failure(error).unwrap();
        assert!(route_failure(&Error::MissingEngine).is_none());
        assert!(route_failure(&Error::OriginTls(io::Error::other("tls"))).is_none());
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
            assert_eq!(cause(&proxy_dial(dialled(kind.into()))), proxy);
            assert_eq!(cause(&origin_dial(dialled(kind.into()))), origin);
        }
        // Of TLS with the proxy it is told whether that failed or the connection under it.
        let tls = |source| Error::ProxyTls {
            source,
            fault: fault(&io::ErrorKind::ConnectionReset.into()),
        };
        let under = cause(&tls(io::ErrorKind::ConnectionReset.into()));
        let reset = straumr_diagnostics::TlsCause::Transport(io::ErrorKind::ConnectionReset);
        assert_eq!(under, Cause::ProxyTls(reset));
        let cut = straumr_tls::tls::Error::Truncated;
        let own = cause(&tls(io::Error::other(cut)));
        let truncated = straumr_diagnostics::TlsFailure::Truncated;
        assert_eq!(
            own,
            Cause::ProxyTls(straumr_diagnostics::TlsCause::Tls(truncated))
        );
        // A socket that timed out is not one that somebody aborted.
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::ConnectionReset] {
            let error = Error::Io(straumr_time::over(kind.into()));
            assert_eq!(cause(&error), Cause::Io(kind));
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
        let clock = Arc::new(Still(crate::testing::monotonic_now()));
        let second = Duration::from_secs(1);
        for (own, outer, limit) in [
            (second, second * 2, TimeLimit::Connector),
            (second, second, TimeLimit::Connector),
            (second * 2, second, TimeLimit::Caller),
            (second, Duration::MAX, TimeLimit::Connector),
            (Duration::MAX, second, TimeLimit::Caller),
            (Duration::MAX, Duration::MAX, TimeLimit::Connector),
        ] {
            let c = ProxyConnector::new(Resolver::direct()).with_timeout(own);
            let (end, first) = c.within(&Cutoff::after(Arc::<Still>::clone(&clock), outer));
            assert!(first == limit, "{own:?} {outer:?}");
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
            proxy_dial(DialError::Unreachable(
                io::ErrorKind::ConnectionRefused.into(),
            ))
        };
        // Whether each step comes before or after the end, and the verdict on
        // a refusal and on a timeout.
        let begin = |a: &Attempt| a.network();
        // The dial judged the time itself.
        let peer = |a: &Attempt| a.peer(true, a.plan.end.left());
        let answered = |a: &Attempt| a.local();
        let next = |a: &Attempt| drop(a.start(ConnectStep::Login));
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
            let start = crate::testing::monotonic_now();
            let clock = Arc::new(Manual(std::sync::Mutex::new(start)));
            let second = Duration::from_secs(1);
            let attempt = attempt_until(Cutoff::after(Arc::<Manual>::clone(&clock), second));
            early.iter().for_each(|step| step(&attempt));
            *clock.0.lock().unwrap() += second;
            late.iter().for_each(|step| step(&attempt));
            let (error, phase, _) = attempt.judge(Some(refused()));
            assert_eq!(matches!(error, Error::Dial { .. }), refusal);
            assert_eq!(phase == Phase::Network, network);
            assert!(attempt.start(ConnectStep::Login).is_err() && attempt.go_on().is_err());
        }
    }

    #[test]
    fn a_timer_verdict_keeps_the_evidence_of_its_own_wait() {
        let clock = straumr_test_support::HandClock::new();
        let attempt = attempt_until(Cutoff::after(clock.handle(), WAITED));
        attempt.start_message().unwrap();
        let (error, phase, waited) = attempt.judge(None);
        attempt.local();
        assert_eq!(attempt.judge(None).2, Duration::ZERO);
        clock.advance(Duration::from_millis(1));
        attempt.start_message().unwrap();
        assert_eq!(attempt.judge(None).2, WAITED - Duration::from_millis(1));
        assert_eq!((phase, waited), (Phase::Network, WAITED));
        assert!(matches!(
            error,
            Error::Timeout {
                step: ConnectStep::Handshake,
                ..
            }
        ));
        attempt.start(ConnectStep::Login).unwrap();
        attempt.begun(Duration::ZERO);
        attempt.peer(true, Duration::MAX);
        assert!(attempt.start_message().is_err());
        assert_eq!(attempt.step(), ConnectStep::Login);
        assert_eq!(attempt.judge(None).1, Phase::Local);
    }

    /// Whatever the work gets done meanwhile, its time is not renewed.
    #[test]
    fn progress_does_not_put_off_the_end() {
        let clock = straumr_test_support::HandClock::new();
        let second = Duration::from_secs(1);
        let attempt = attempt_until(Cutoff::after(clock.handle(), second * 10));
        let mut pieces = 0;
        let work = std::future::poll_fn(|cx| -> Poll<Result<()>> {
            attempt.network();
            pieces += 1;
            clock.advance(second);
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        let (error, phase, _) = future::block_on(attempt.run(work)).unwrap_err();
        assert!(matches!(error, Error::Timeout { .. }) && phase == Phase::Network);
        assert_eq!(pieces, 10);
    }

    /// Time that ran out before every address was tried lets the next route be
    /// tried and says nothing about the proxy. A local failure outweighs it.
    #[test]
    fn a_partial_dial_is_no_evidence_against_the_proxy() {
        let clock = Arc::new(straumr_http::SystemClock);
        let attempt = Arc::new(attempt_until(Cutoff::after(clock, Duration::from_secs(60))));
        let waits = |wait: Option<bool>| match wait {
            Some(all_tried) => attempt.peer(all_tried, Duration::MAX),
            None => attempt.local(),
        };
        let phase = || attempt.judge(None).1;
        for (heard, expected, retry, down) in [
            (&[][..], Phase::Local, false, false),
            (&[Some(false)], Phase::PartialDial, true, false),
            (&[Some(true)], Phase::Network, true, true),
            (&[Some(false), Some(true)], Phase::Network, true, true),
            (&[Some(false), None], Phase::Local, false, false),
        ] {
            attempt.start(ConnectStep::Login).unwrap();
            heard.iter().copied().for_each(waits);
            assert_eq!(phase(), expected, "{heard:?}");
            let evidence = |error: Error| error.evidence(Reach::Dialing, expected, WAITED);
            let silent = evidence(timed_out()) == Evidence::Silent(WAITED);
            assert_eq!(silent, down);
            // An error that names its own cause needs no phase.
            assert_eq!(evidence(Error::Closed), Evidence::Failed);
            let routed = timed_out().fallback(Reach::Dialing, None, expected);
            assert_eq!(matches!(routed, Failure::Retry(_)), retry);
        }
    }

    /// Whoever's limit it was. What went on something else, or on another address, is no
    /// silence of the proxy's.
    #[test]
    fn only_the_time_that_the_peer_was_given_counts() {
        let time = Duration::from_secs(2);
        let moment = Duration::from_millis(1);
        type Step = Option<bool>;
        // Each step comes a moment after the one before: an address is tried, or a wait
        // for something of the peer's begins.
        for (steps, given) in [
            (&[][..], Duration::ZERO),
            (&[None], time - moment),
            (&[Some(true)], time - moment),
            (&[Some(false), Some(true)], time - moment * 2),
            // It is the same wait as before.
            (&[Some(true), None], time - moment),
        ] as [(&[Step], _); 5]
        {
            for limit in [TimeLimit::Caller, TimeLimit::Connector] {
                let clock = straumr_test_support::HandClock::new();
                let mut attempt = attempt_until(Cutoff::after(clock.handle(), time));
                attempt.plan.limit = limit;
                for step in steps {
                    clock.advance(moment);
                    match step {
                        Some(all_tried) => attempt.peer(*all_tried, attempt.plan.end.left()),
                        None => attempt.network(),
                    }
                }
                assert_eq!(attempt.judge(None).2, given, "{steps:?}");
            }
        }
    }

    /// The proxy listens on the second address of its name only. The time ends
    /// behind each reading of the clock in turn, until it was the network that was
    /// waited for and the second address was never tried.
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
                let passed = if *reads > self.at { 11 } else { 0 };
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
                start: crate::testing::monotonic_now(),
                reads: Mutex::default(),
                at,
            }));
            let opened = future::block_on(c.connect(&target));
            // Connections are served in order: any earlier one is the proxy's.
            let own = std::net::TcpStream::connect(second.address()).unwrap();
            let own = own.local_addr().unwrap();
            let tried = std::iter::from_fn(|| seen.recv().ok())
                .take_while(|from| *from != own)
                .count();
            // The next route would have been tried if there was time for it.
            let retried = |e: ConnectError| e.route().is_none() && e.others().len() == 1;
            let untried = opened.err().is_some_and(retried) && tried == 0;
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
            timed_out().fallback(progress.get(), Some(socks(3)), Phase::Network),
            Failure::Final(Error::Socks(reply)) if reply.code() == 3
        ));
        assert!(matches!(
            socks(5).fallback(progress.get(), Some(socks(3)), Phase::Network),
            Failure::Final(Error::Socks(reply)) if reply.code() == 5
        ));
    }
}
