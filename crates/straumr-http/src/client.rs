#[cfg(test)]
mod defaults;
mod dial;
mod gate;
mod policy;
use straumr_http_core::{self as h1, h2};
mod pool;

use super::*;
use crate::limits::{BodyBudget, BodyFailure, CHUNK, DEFAULT_REPRESENTATION_LIMIT, OFFER_TIME};
use crate::{
    body::Reader,
    session::{self, Claim, Entry, Home, Reservation, Slot, Slots, Stamp, Waiter, Waiting},
    transport::held_to,
};
use dial::{Dialed, Dialing};
#[cfg(feature = "blocking")]
use futures_lite::future::block_on;
use futures_lite::{AsyncRead, AsyncReadExt};
pub use policy::{AdmissionFailure, ReservedHeader};
use policy::{RedirectPolicy, RedirectStep, RequestPolicy, Route, repeats};
use pool::{Checkout, Pool, Recalled, RoutePartition, Way};
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Context, Poll},
};
use straumr_time::Alarm;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Redirect {
    #[default]
    Manual,
    SameOrigin(NonZeroUsize),
    Follow(NonZeroUsize),
}
/// Why automatic redirect handling returned the redirect response.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectRefusal {
    /// The destination has a different origin and the policy is same-origin only.
    CrossOrigin,
    /// Following to a different origin would forward the request body.
    CrossOriginBody,
    /// Following requires replaying a body that can only be sent once.
    UnreplayableBody,
    /// As many redirects were followed as [`Redirect`] allows.
    TooManyRedirects,
    /// The response came over HTTPS and points to a URL without it.
    Downgrade,
    /// There is more than one `Location`, or it is no URL that a request can be
    /// sent to.
    InvalidLocation,
    /// This client sends no request like the one asked for: its URL has
    /// credentials or a scheme that [`Config::scheme_policy`] refuses, or it is
    /// over a limit.
    Inadmissible(AdmissionFailure),
}

/// Whether the client makes a request again by itself. Redirects are a matter of
/// [`Redirect`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Replay {
    /// Every failure is the caller's to deal with.
    #[default]
    Never,
    /// Make a request once more if the pooled connection that it was given turns out
    /// to be gone. A server can close one just as a request starts on it.
    ///
    /// All of this has to hold:
    /// - The connection was in the pool, and was not dialled for this request.
    /// - It closed, broke or did not answer an HTTP/2 ping, or the server's `GOAWAY`
    ///   left the request out: [`ErrorKind::ConnectionClosed`],
    ///   [`Transport`](ErrorKind::Transport), [`Truncated`](ErrorKind::Truncated),
    ///   [`PingTimeout`](ErrorKind::PingTimeout) or [`GoAway`](ErrorKind::GoAway).
    /// - Nothing had come that is known to belong to an answer to this request, not even
    ///   a part of its head.
    /// - The method is idempotent (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE`),
    ///   or it is certain that nobody acted on the request, which then can be any.
    /// - The body was made with [`Body::bytes`] or [`Body::empty`], as those of
    ///   [`Request::json`] and [`Request::form`] are. One that is read from somewhere,
    ///   a [`Multipart`] among them, cannot be sent twice.
    ///
    /// The second attempt goes to a connection that came into the pool after the first
    /// was lost, and to a new one if there is none. So it does not meet another that
    /// has been as idle as that. It counts towards the same total timeout, and every
    /// redirect that is followed can have one too. It is the last: if it fails, that is
    /// the error, with the first one in [`Error::lost_attempts`]. It can also find no
    /// connection, or no place for one ([`ErrorKind::PoolFull`]).
    ///
    /// The server can have acted on the first attempt, so a `DELETE` that is made again
    /// can be answered 404, and a `PUT` with a condition 412, though it was this very
    /// request that did it. [`Response::lost_attempts`] tells.
    StaleConnection,
}

/// Allowed URL schemes for requests and redirect destinations.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SchemePolicy {
    #[default]
    Any,
    HttpsOnly,
    /// Require HTTPS except for direct loopback HTTP.
    HttpsOrLoopback,
}

/// Which version of HTTP to ask a server for. [`Response::protocol`] says which one
/// it was.
///
/// A connector of the application's own can return a connection that speaks another
/// version than it was asked for, and that is used as it is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolPolicy {
    #[default]
    Http1,
    /// Offer HTTP/2 and HTTP/1.1 to `https` servers by ALPN, and speak what they
    /// select, or HTTP/1.1 if they select nothing. Speak HTTP/1.1 to `http` servers.
    NegotiateHttp2OverTls,
    /// Treat `https` servers as [`Self::NegotiateHttp2OverTls`] does, with the fallback to
    /// HTTP/1.1. Speak HTTP/2 to `http` servers without asking.
    ///
    /// That goes for every `http` server that the client gets to, by a redirect too.
    /// Use this only if every one of them accepts that on its `http` port. That a server
    /// selects HTTP/2 over TLS does not tell.
    Http2PriorKnowledgeOnHttp,
}

impl ProtocolPolicy {
    /// For [`Target::preferred_protocol`](crate::Target::preferred_protocol).
    fn preferred(self, scheme: h2::conn::Scheme) -> Protocol {
        match (self, scheme) {
            (Self::Http1, _) | (Self::NegotiateHttp2OverTls, h2::conn::Scheme::Http) => {
                Protocol::Http1
            }
            (Self::NegotiateHttp2OverTls | Self::Http2PriorKnowledgeOnHttp, _) => Protocol::Http2,
        }
    }
}

/// Retention policy for idle pooled connections. Each idle connection on the
/// blocking driver keeps its own system thread with the default stack.
#[derive(Debug, Clone, Copy)]
pub struct IdlePool {
    pub timeout: NonZeroDuration,
    /// How many idle connections one origin keeps, whatever route or runtime they
    /// are for. One that becomes idle beyond that stays for a second, for the next
    /// of several requests at once, and is closed then if the limit still leaves no
    /// room for it. So bursts that come closer than that can find their
    /// connections again. This is what is kept in the long run, and no bound on the
    /// sockets and threads there are at any time: those are
    /// [`Config::max_connections_per_host`] and
    /// [`ClientLimits::connections`](crate::ClientLimits::connections). A new
    /// connection that would go over them takes the place of an idle one, and
    /// first of one that is beyond this limit.
    pub max_per_host: NonZeroUsize,
}

/// Pool, connector and timeout policy shared by clones. The total deadline
/// spans queueing, DNS, redirects, headers and the last read of the body.
///
/// [`Duration::MAX`] turns off any of the times here, in [`IdlePool`], in
/// [`ClientLimits::attempt_delay`](crate::ClientLimits::attempt_delay) and in
/// a [`Request`], and nothing else does. Any other value is a limit, however
/// large. A time that cannot be zero is a [`NonZeroDuration`].
#[derive(Clone)]
pub struct Config {
    /// Default: `ClientLimits::default()`.
    pub limits: crate::ClientLimits,
    /// Every time here runs on this clock, except what the system does by itself
    /// for [`Self::tcp_keepalive`]. Without one it is the driver's own, which
    /// is [`Driver::clock`]. A connector gets it with
    /// [`Target::deadline`](crate::Target::deadline).
    ///
    /// A blocking client needs timers that advance while its thread waits.
    /// Avoid a Tokio runtime's clock here for blocking calls, since the
    /// waiting thread may be the one that has to drive that runtime.
    /// Default: system clock for blocking, current runtime clock for Tokio.
    pub clock: Option<Arc<dyn Clock>>,
    /// Default: HTTP/1.1.
    pub protocol: ProtocolPolicy,
    /// Every request needs a connection, so there has to be some time for it.
    /// Default: 10 s.
    pub connect_timeout: NonZeroDuration,
    /// Default: 120 s.
    pub head_timeout: Duration,
    /// Default: 30 s.
    pub idle_timeout: Duration,
    /// Default: 600 s.
    pub total_timeout: Duration,
    /// With `Request::expect_continue`, wait this long for `100 Continue` from
    /// when the connection takes the request. If the head is still being sent
    /// when the wait expires, the body can follow it immediately.
    /// Default: 1 s.
    pub continue_timeout: Duration,
    /// Idle time before TCP probes the peer. [`Duration::MAX`] leaves the setting
    /// of the system as it is. Any other time is rounded up to a positive whole
    /// second on Unix or millisecond on Windows, and down to 32767 seconds, a
    /// little over nine hours, since Linux takes no more.
    /// Default: 60 s.
    pub tcp_keepalive: Duration,
    /// How long an HTTP/2 connection is silent before it is sent a `PING`. With
    /// [`Duration::MAX`] there are none.
    /// Default: 30 s.
    pub ping_interval: NonZeroDuration,
    /// How long the answer to a `PING` may take. With [`Duration::MAX`] one is
    /// sent, and nothing ends the connection for want of an answer.
    /// Default: 10 s.
    pub ping_timeout: NonZeroDuration,
    /// Idle connection retention. `None` disables reuse, while a timeout of
    /// [`Duration::MAX`] keeps connections for ever.
    /// Default: 60 s, up to 8 idle connections per host.
    pub idle_pool: Option<IdlePool>,
    /// Connections to one origin that wait to be dialed, are being dialed,
    /// take requests or still have one under way. One that is only closing no
    /// longer counts. At least 1.
    ///
    /// A request that would need one more is refused at once with
    /// [`ErrorKind::PoolFull`] and does not wait. A connection becomes free when
    /// whoever has the response on it has read that or let go of it, which can be
    /// the very caller that asks, or one that is waiting for it. A wait for that
    /// might end with nothing but the timeout. What a request does wait for ends by
    /// itself: a dial that it can share, a place that is offered to somebody else for
    /// a moment, and a connection that is closing. To have requests wait in line, put
    /// a semaphore in front of the client with as many permits as may be under way,
    /// and hold one until the body was read. The refused attempt has sent nothing,
    /// but a redirect or an attempt before it can have: see
    /// [`Error::unprocessed`].
    /// Default: 64 across the 256 total connections allowed by default.
    pub max_connections_per_host: usize,
    /// Where a host is dialed, whatever the port in the URL, instead of looking
    /// it up. The host as `Url::host_str` gives it: in lower case, an
    /// international name in its `xn--` form, an IPv6 address in brackets, and
    /// with a final dot only for URLs that have one. No URL has any other, so
    /// that is an invalid setting.
    /// Default: empty.
    pub addresses: HashMap<String, SocketAddr>,
    /// Its future is polled by the request that needs the connection. If that is not
    /// polled itself while others wait for the dial, a task on the same Tokio runtime does
    /// it, so do not count on task-local values. If it panics there, the panic goes on in
    /// that request.
    /// Default: direct.
    pub connector: Arc<dyn Connector>,
    /// Looks up every name that is dialled from here, whichever connector there is: that
    /// of the origin on a direct connection, and that of a proxy. The name of an origin
    /// behind a proxy goes to the proxy, unless that takes addresses only. Address pins
    /// take precedence. See [`Resolver`].
    /// Default: system resolver.
    pub resolver: Option<Arc<dyn Resolver>>,
    /// Default: manual.
    pub redirects: Redirect,
    /// Whether a request is made again if its pooled connection is gone.
    /// Default: never.
    pub replay: Replay,
    /// Default: any HTTP or HTTPS origin.
    pub scheme_policy: SchemePolicy,
    /// Limit representation bytes before content decoding.
    /// Default: 2 GiB.
    pub wire_limit: WireBytes,
    /// Default: enabled.
    pub decode: bool,
    /// Limit body bytes after content decoding. [`Request::decoded_limit`]
    /// overrides it.
    /// Default: 2 GiB.
    pub decoded_limit: DecodedBytes,
    /// Default: none.
    pub user_agent: Option<HeaderValue>,
}
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("limits", &self.limits)
            .field("protocol", &self.protocol)
            .field("connect_timeout", &self.connect_timeout)
            .field("head_timeout", &self.head_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("total_timeout", &self.total_timeout)
            .field("continue_timeout", &self.continue_timeout)
            .field("tcp_keepalive", &self.tcp_keepalive)
            .field("ping_interval", &self.ping_interval)
            .field("ping_timeout", &self.ping_timeout)
            .field("idle_pool", &self.idle_pool)
            .field("max_connections_per_host", &self.max_connections_per_host)
            .field("redirects", &self.redirects)
            .field("replay", &self.replay)
            .field("scheme_policy", &self.scheme_policy)
            .field("wire_limit", &self.wire_limit)
            .field("decode", &self.decode)
            .field("decoded_limit", &self.decoded_limit)
            .finish_non_exhaustive()
    }
}
impl Config {
    /// Check client settings before constructing a client. A client limit or pin refusal is
    /// [`ErrorKind::Invalid`] and has an [`InvalidSetting`] as its source.
    ///
    /// After those checks, any error from [`Connector::check`] is returned
    /// unchanged, including [`ErrorKind::TlsSetup`]. A successful check
    /// cannot guarantee that loading roots or running a factory will succeed.
    ///
    /// Each setting has to be usable by itself, for HTTP/1.1 and HTTP/2 alike
    /// and whatever `protocol` asks for, since a connector can return either.
    /// A request that the settings together leave no room for is refused when
    /// it is sent.
    pub fn validate(&self) -> Result<()> {
        self.derive().map(drop)
    }

    /// The limits of both cores, if every setting is valid.
    fn derive(&self) -> Result<(h1::Limits, h2::conn::Config)> {
        let invalid =
            |setting| Error::with_source(ErrorKind::Invalid, InvalidSetting::new(setting));
        let limits = &self.limits;
        // Review zero semantics whenever a limit is added.
        let crate::ClientLimits {
            origins: _,
            request_fields: _,
            url_bytes: _,
            request_field_bytes: _,
            h1_response_head_bytes: _,
            h1_response_fields: _,
            interim: _,
            h2_response_header_list_size: _,
            h1_read_ahead: _,
            h2_streams: _,
            h2_stream_window: _,
            h2_connection_window: _,
            attempt_delay: _,
            dns: _,
            buffered_body: _,
            connections: _,
        } = limits;
        use ClientSetting::*;
        for (id, valid) in [
            (Origins, limits.origins > 0),
            (Connections, limits.connections > 0),
            (UrlBytes, limits.url_bytes >= "http://a/".len()),
            (H1ReadAhead, limits.h1_read_ahead > 0),
            (MaxConnectionsPerHost, self.max_connections_per_host > 0),
        ] {
            if !valid {
                return Err(invalid(id));
            }
        }
        // Silently ignoring an invalid pin would let DNS choose the destination.
        if let Some(host) = self.addresses.keys().find(|host| !is_url_host(host)) {
            return Err(Error::with_source(
                ErrorKind::Invalid,
                InvalidSetting::address(host),
            ));
        }
        macro_rules! apply {
            ($builder:expr, $method:ident, $field:ident,$id:ident) => {
                $builder.$method(limits.$field).map_err(|why| {
                    Error::with_source(ErrorKind::Invalid, InvalidSetting::protocol($id, why))
                })
            };
        }
        let h1 = h1::Limits::new()
            .with_max_body(h1::BodyLimit(u64::MAX))
            .with_max_interim(limits.interim);
        let h1 = apply!(
            h1,
            try_with_max_header_bytes,
            h1_response_head_bytes,
            H1ResponseHeadBytes
        )?;
        let h1 = apply!(
            h1,
            try_with_max_headers,
            h1_response_fields,
            H1ResponseFields
        )?;
        // One setting is for all of these, so they also go up with it, which the
        // core would not have them do by itself.
        let h1 = apply!(
            h1,
            try_with_max_trailer_bytes,
            h1_response_head_bytes,
            H1ResponseHeadBytes
        )?;
        let h1 = apply!(
            h1,
            try_with_max_chunk_extension_bytes,
            h1_response_head_bytes,
            H1ResponseHeadBytes
        )?;
        let h1 = apply!(
            h1,
            try_with_max_interim_bytes,
            h1_response_head_bytes,
            H1ResponseHeadBytes
        )?;
        let h1 = apply!(
            h1,
            try_with_max_trailer_fields,
            h1_response_fields,
            H1ResponseFields
        )?;
        // The engine derives from the list size how much a field block may take
        // before it is decoded, in bytes and in frames, so that this refuses
        // nothing that the setting allows.
        let h2 = h2::conn::Config::new().max_interim(limits.interim);
        let h2 = apply!(
            h2,
            try_max_header_list_size,
            h2_response_header_list_size,
            H2ResponseHeaderListSize
        )?;
        let h2 = apply!(h2, try_max_concurrent_streams, h2_streams, H2Streams)?;
        let h2 = apply!(h2, try_stream_window, h2_stream_window, H2StreamWindow)?;
        let h2 = apply!(
            h2,
            try_connection_window,
            h2_connection_window,
            H2ConnectionWindow
        )?;
        self.connector.check()?;
        Ok((h1, h2))
    }
}

/// Whether a URL can have this very host, in this spelling.
fn is_url_host(host: &str) -> bool {
    Url::parse(&format!("http://{host}/")).is_ok_and(|url| url.host_str() == Some(host))
}

/// A configuration that has been found valid, with the limits of both cores worked
/// out from it. Nothing can change it, so a connection that has been made finds no
/// limit it cannot use.
pub(crate) struct Settings {
    config: Config,
    pub(crate) h1: h1::Limits,
    pub(crate) h2: h2::conn::Config,
}

impl Settings {
    pub(crate) fn new(config: Config) -> Result<Self> {
        let (h1, h2) = config.derive()?;
        Ok(Self { config, h1, h2 })
    }
}

impl std::ops::Deref for Settings {
    type Target = Config;

    fn deref(&self) -> &Config {
        &self.config
    }
}

impl Default for Config {
    fn default() -> Self {
        use crate::limits as defaults;
        Self {
            limits: crate::ClientLimits::default(),
            clock: None,
            protocol: ProtocolPolicy::default(),
            connect_timeout: const {
                NonZeroDuration::new(crate::socket::DEFAULT_CONNECT_TIMEOUT).unwrap()
            },
            head_timeout: defaults::HEAD_TIMEOUT,
            idle_timeout: defaults::IDLE_TIMEOUT,
            total_timeout: defaults::TOTAL_TIMEOUT,
            continue_timeout: defaults::CONTINUE_TIMEOUT,
            tcp_keepalive: crate::socket::DEFAULT_TCP_KEEPALIVE,
            ping_interval: NonZeroDuration::new(defaults::PING_INTERVAL).unwrap(),
            ping_timeout: NonZeroDuration::new(defaults::PING_TIMEOUT).unwrap(),
            idle_pool: Some(IdlePool {
                timeout: NonZeroDuration::new(defaults::IDLE_RETENTION).unwrap(),
                max_per_host: NonZeroUsize::new(defaults::IDLE_PER_HOST).unwrap(),
            }),
            max_connections_per_host: defaults::PER_HOST,
            addresses: HashMap::new(),
            connector: Arc::new(Direct::default()),
            resolver: None,
            redirects: Redirect::default(),
            replay: Replay::default(),
            scheme_policy: SchemePolicy::default(),
            wire_limit: WireBytes(DEFAULT_REPRESENTATION_LIMIT),
            decode: true,
            decoded_limit: DecodedBytes(DEFAULT_REPRESENTATION_LIMIT),
            user_agent: None,
        }
    }
}
/// Where a call has got to. The total deadline sees it too, even while the
/// request itself is owned by the connection task.
#[derive(Clone)]
struct Hop {
    origin: Arc<url::Origin>,
    /// `None` until the request has a place on a connection.
    progress: Option<Arc<session::Progress>>,
    /// The requests that were answered with a redirect. The last bytes of one
    /// can still be on their way out when the next is made.
    earlier: Vec<Arc<session::Progress>>,
    /// The attempts at this request and at those before it that were made again.
    lost: Vec<Error>,
}

struct Acquisition {
    place: Reservation,
    source: ReservationSource,
    connect_end: Deadline,
}
#[derive(PartialEq, Eq)]
enum ReservationSource {
    Inventory,
    Dial,
}

enum Attempt {
    Initial,
    Replacement { newer_than: Stamp },
}
impl Attempt {
    fn floor(&self) -> Option<Stamp> {
        match self {
            Self::Initial => None,
            Self::Replacement { newer_than } => Some(*newer_than),
        }
    }
}

/// Only the caller waiting for a connection needs a stage. A response keeps
/// the hop alone to attribute later body errors.
struct Connecting {
    hop: Hop,
    /// What the request does as long as it has no connection. Kept here, so that
    /// a deadline that ends all of it from outside can say what it ended.
    stage: Option<ConnectStage>,
    /// Of the last dial, which can go on while the request is not polled.
    connects: Arc<AtomicBool>,
    /// The connection that is dialled for this request. `None` if none is, and once it has one.
    dial: Option<ClientConnection>,
}

impl Connecting {
    fn stage(&self) -> Option<ConnectStage> {
        match self.stage {
            Some(ConnectStage::Pool) if self.connects.load(SeqCst) => Some(ConnectStage::Connector),
            stage => stage,
        }
    }
}

impl Hop {
    /// Everything that `error` says of a request is replaced by what is known of
    /// this one.
    fn failure(&self, error: Error) -> Error {
        let (stream, mut evidence) =
            session::Progress::evidence(self.progress.as_deref(), &self.earlier);
        for attempt in &self.lost {
            evidence.dispatch = evidence
                .dispatch
                .max(attempt.dispatch().unwrap_or(crate::Dispatch::MaybeSent));
            evidence.unprocessed &= attempt.unprocessed();
        }
        error.of(&self.origin, stream, evidence, &self.lost)
    }

    /// The request is made again behind `error`, which is about this attempt alone.
    fn lose(&mut self, error: Error) {
        let progress = self.progress.take();
        let (stream, evidence) = session::Progress::evidence(progress.as_deref(), &[]);
        self.lost
            .push(error.of(&self.origin, stream, evidence, &[]));
    }
}

/// Which limit is over, the total first. `connect` is never later than it. From
/// one reading, or the total could end between two and `connect`, which ends
/// with it, be named.
fn too_late(total: &Cutoff, connect: &Cutoff) -> Option<ErrorKind> {
    if connect.end() == straumr_time::Deadline::NEVER {
        return None;
    }
    let now = straumr_time::now(total.clock().as_ref());
    if total.end().passed(now) {
        Some(ErrorKind::TotalTimeout)
    } else {
        connect
            .end()
            .passed(now)
            .then_some(ErrorKind::ConnectTimeout)
    }
}

/// What a step came to if it took no longer than it may. A failure that is not
/// a matter of time stays, and is the cause of the total's.
fn in_time<T>(total: &Cutoff, connect: &Cutoff, result: Result<T>) -> Result<T> {
    let late = too_late(total, connect);
    let value = match result {
        Err(e) if late == Some(ErrorKind::TotalTimeout) => {
            return Err(e.behind_total(total.end()));
        }
        result => result?,
    };
    late.map_or(Ok(value), |late| Err(Error::new(late)))
}

/// A cutoff race stops late successes, but returns failures as they came.
/// A reader or the connection can fail in the poll that spends the last
/// of the request's time. Keep that failure behind the total timeout too.
fn within_total<T>(total: &Cutoff, result: Result<T>) -> Result<T> {
    match result {
        Err(error) if error.kind() == ErrorKind::TotalTimeout => Err(error),
        Err(error) if total.expired() => Err(error.behind_total(total.end())),
        Ok(_) if total.expired() => Err(Error::new(ErrorKind::TotalTimeout)),
        result => result,
    }
}

/// Pools its connections. One is used again only from the Tokio runtime it was
/// opened in, since that has to run for the connection to go on. A runtime
/// that is neither run nor shut down also keeps the places its connections
/// have in [`Config::limits`].
#[derive(Clone)]
pub struct Client {
    cfg: Arc<Settings>,
    pool: Arc<Pool>,
    driver: Driver,
}
#[cfg(feature = "blocking")]
/// Each connection runs on its own system thread with the default stack,
/// including while idle. Disabling reuse starts a thread per new connection.
#[derive(Clone)]
pub struct BlockingClient(Client);

impl Client {
    /// Construct a client, to be used inside a Tokio runtime. Panics if the
    /// configuration is invalid.
    #[cfg(feature = "tokio")]
    pub fn tokio(cfg: Config) -> Self {
        Self::try_tokio(cfg).expect("invalid HTTP client configuration")
    }
    /// Construct a Tokio client after validating the configuration.
    #[cfg(feature = "tokio")]
    pub fn try_tokio(cfg: Config) -> Result<Self> {
        Self::new(cfg, Driver::Tokio)
    }
    fn new(cfg: Config, driver: Driver) -> Result<Self> {
        Self::for_purpose(cfg, driver, ClientPurpose::Application)
    }
    fn for_purpose(cfg: Config, driver: Driver, purpose: ClientPurpose) -> Result<Self> {
        let cfg = Settings::new(cfg)?;
        Ok(Self {
            pool: Pool::new(&cfg, purpose),
            cfg: Arc::new(cfg),
            driver,
        })
    }

    /// A place on a connection that came into the pool after `after`, and whether it
    /// did so for somebody else, with the end of the time to connect. See [`Pool::checkout`].
    async fn acquire(
        &self,
        host: &OriginHost,
        total: &Cutoff,
        home: &Home,
        route: Route,
        after: Option<Stamp>,
        call: &mut Connecting,
    ) -> Result<Acquisition> {
        let cfg = &self.cfg;
        let origin = Arc::clone(&call.hop.origin);
        let deadline = total.within(cfg.connect_timeout.get());
        let end = deadline.end();
        let preferred = cfg.protocol.preferred(host.scheme());
        let routing = match route {
            Route::Configured(_) => cfg.connector.route(host, &deadline),
            Route::Loopback(_) => None,
        };
        let mut connector = Arc::clone(&cfg.connector);
        let mut partition = RoutePartition::Shared;
        // The first checkout tells the pool what the connector said.
        let mut asked = None;
        if let Some(routing) = routing {
            call.stage = Some(ConnectStage::Pool);
            let path = host.url().path().into();
            let recalled = self
                .pool
                .recall(&origin, preferred, path, home, after, &deadline);
            asked = match in_time(total, &deadline, recalled)? {
                Recalled::Reused(place) => {
                    call.stage = None;
                    return Ok(Acquisition {
                        place: place,
                        source: ReservationSource::Inventory,
                        connect_end: end,
                    });
                }
                Recalled::Ask(asked) => Some(asked),
            };
            call.stage = Some(ConnectStage::Connector);
            let routed = home.run(held_to(&deadline, routing)).await;
            // An answer that came in time goes to the pool, which judges the time after it.
            let routed = routed.or_else(|error| in_time(total, &deadline, Err(error)))?;
            connector = routed.connector;
            partition = RoutePartition::Chosen(routed.route);
        }
        // Once more if the dial was ended for this caller while nobody polled it.
        let (stream, ticket) = loop {
            call.stage = Some(ConnectStage::Pool);
            call.dial = None;
            let checkout = self.pool.checkout(
                &origin,
                preferred,
                Way {
                    partition: partition.clone(),
                    asked: asked.take(),
                },
                home,
                after,
                &deadline,
            );
            let checkout = in_time(total, &deadline, checkout.await)?;
            let ticket = match checkout {
                Checkout::Reused(r) => {
                    call.stage = None;
                    return Ok(Acquisition {
                        place: r,
                        source: ReservationSource::Inventory,
                        connect_end: end,
                    });
                }
                Checkout::Dialed(stream, ticket) => break (stream, ticket),
                Checkout::Dial(ticket) => ticket,
            };
            let connection = ticket.connection();
            call.dial = Some(connection);
            let (address, loopback) = match route {
                Route::Configured(addr) => (addr, false),
                Route::Loopback(addr) => (addr, true),
            };
            let target = Target {
                origin: host.clone(),
                deadline: deadline.clone(),
                address,
                preferred_protocol: preferred,
                context: DialContext::of(
                    connection,
                    DialOptions {
                        resolver: cfg.resolver.clone(),
                        dns: cfg.limits.dns.clone(),
                        attempt_delay: cfg.limits.attempt_delay,
                        keepalive: cfg.tcp_keepalive,
                    },
                ),
                driver: self.driver,
                requirement: RouteRequirement::Any,
            };
            let connector = Arc::clone(&connector);
            let work = async move {
                let connector = if loopback { &Tcp } else { connector.as_ref() };
                target.connect(connector).await
            };
            let mut dialing = Dialing::new(ticket, &deadline, work);
            call.connects = dialing.connects();
            let dialed = std::future::poll_fn(|cx| dialing.poll(cx));
            match in_time(total, &deadline, dialed.await)? {
                Dialed::Here(stream, ticket) => break (stream, ticket),
                Dialed::Elsewhere => call.connects = Arc::default(),
            }
        };
        call.connects = Arc::default();
        call.dial = Some(ticket.connection());
        // If this took too long, the connection is there for another request.
        let connected = ticket.connected(stream, cfg, total.clock());
        let reservation = in_time(total, &deadline, connected)?;
        call.stage = None;
        call.dial = None;
        Ok(Acquisition {
            place: reservation,
            source: ReservationSource::Dial,
            connect_end: end,
        })
    }

    /// Send a request and wait for the head of its response.
    ///
    /// Outside a Tokio runtime a client for Tokio returns
    /// [`InvalidRequest::Runtime`].
    ///
    /// # Panics
    /// Tokio can panic if its runtime lacks the time or I/O driver.
    pub async fn send(&self, req: Request) -> Result<Response> {
        self.send_until(req, None).await
    }

    /// Like [`Self::send`], with an outer deadline through the last body read.
    /// A timeout preserves the request's dispatch and processing evidence.
    /// Use [`Driver::clock`] in the same runtime, or clone the configured
    /// clock. Independent pausable clocks give [`InvalidRequest::Clock`].
    ///
    /// # Panics
    /// Tokio can panic if its runtime lacks the time or I/O driver.
    pub async fn send_within(&self, req: Request, cutoff: &Cutoff) -> Result<Response> {
        self.send_until(req, Some(cutoff)).await
    }

    async fn send_until(&self, req: Request, outer: Option<&Cutoff>) -> Result<Response> {
        let mut call = Connecting {
            hop: Hop {
                origin: Arc::new(req.url.origin()),
                progress: None,
                earlier: Vec::new(),
                lost: Vec::new(),
            },
            stage: None,
            connects: Arc::default(),
            dial: None,
        };
        // Once for the whole request: what it leaves with a connection is
        // judged there, on the same time.
        let home = Home::current(self.driver).map_err(|error| call.hop.failure(error))?;
        let clock = self.cfg.clock.clone().unwrap_or_else(|| home.clock());
        let timeout = req.timeout.unwrap_or(self.cfg.total_timeout);
        let total = match outer {
            None => Cutoff::after(clock, timeout),
            // Connections are pooled on the client's clock, and are given the
            // end of the request without one.
            Some(outer) if straumr_time::same_time(outer.clock(), &clock) => {
                Cutoff::until(clock, outer.end()).within(timeout)
            }
            Some(_) => return Err(call.hop.failure(Error::invalid(InvalidRequest::Clock))),
        };
        let result = total
            .race(
                self.follow(req, &total, &home, &mut call),
                Error::new(ErrorKind::TotalTimeout),
            )
            .await;
        // A request that fails is no event, whatever its reason and its time limit: this goes to
        // the one who made it. What it says of a connection or a dial is told as the end of that.
        within_total(&total, result).map_err(|error| {
            let error = match (error.connection(), call.dial) {
                (None, Some(dial)) => error.of_dial(dial),
                _ => error,
            };
            call.hop.failure(error.timed_out_in(call.stage()))
        })
    }
    async fn follow(
        &self,
        req: Request,
        total: &Cutoff,
        home: &Home,
        call: &mut Connecting,
    ) -> Result<Response> {
        let cfg = &self.cfg;
        let mut redirects = RedirectPolicy::new(req.redirects.unwrap_or(cfg.redirects));
        let replay = req.replay.unwrap_or(cfg.replay);
        let mut attempt = Attempt::Initial;
        let mut admitted = RequestPolicy::admit(req, cfg, false)?;
        loop {
            let request = &mut admitted.request;
            // A declared zero is already a complete body on the wire. Prove
            // EOF before acquiring a connection, even with Expect enabled.
            let probe = request.body.length == Some(0) && !request.body.is_empty();
            if probe {
                // The reader is the caller's, and is not begun too late.
                if total.expired() {
                    return Err(Error::new(ErrorKind::TotalTimeout));
                }
                let mut reader = std::mem::replace(&mut request.body, Body::empty()).open();
                reader.read(&mut [0]).await.map_err(Error::request_body)?;
                request.expect_continue = false;
            }
            if total.expired() {
                return Err(Error::new(ErrorKind::TotalTimeout));
            }
            let sent = admitted.sent();
            let Acquisition {
                place: reserve,
                source,
                connect_end,
            } = self
                .acquire(
                    &admitted.host,
                    total,
                    home,
                    admitted.route,
                    attempt.floor(),
                    call,
                )
                .await?;
            let hop = &mut call.hop;
            let progress = reserve.progress();
            hop.progress = Some(Arc::clone(&progress));
            // A redirect can use the verified empty body, but stale retries
            // require bytes supplied by the caller, even at length zero.
            let again = (source == ReservationSource::Inventory
                && !probe
                && matches!(attempt, Attempt::Initial)
                && replay == Replay::StaleConnection)
                .then(|| admitted.again())
                .flatten();
            // The pool gave out a connection on the same time as `total`.
            let started = reserve
                .start(admitted.request, admitted.host, connect_end, total.end())
                .await;
            let (mut head, reader) = match started {
                Ok(answer) => answer,
                Err(error) => {
                    let loss = progress.loss();
                    let repeats = |next: &policy::Admitted| {
                        repeats(error.kind(), loss, &next.request.method) && !total.expired()
                    };
                    let Some(next) = again.filter(repeats) else {
                        return Err(error);
                    };
                    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpReplay {
                        connection: progress.connection(),
                        failure: error.diagnostic()
                    });
                    hop.lose(error);
                    attempt = Attempt::Replacement {
                        newer_than: loss.retired.unwrap_or_else(|| self.pool.lost()),
                    };
                    admitted = next;
                    continue;
                }
            };
            let expected = sent.expected(&head)?;
            let redirect_refused = match redirects.next(&sent, &hop.origin, &mut head, cfg) {
                RedirectStep::Final => None,
                // The response says so to its caller, which is why no event does. Of one
                // that is followed the caller hears nothing.
                RedirectStep::Refused(reason) => Some(reason),
                RedirectStep::Follow {
                    next,
                    origin,
                    cross_origin,
                } => {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpRedirect {
                        connection: progress.connection(),
                        cross_origin
                    });
                    drop(reader);
                    admitted = next;
                    hop.origin = Arc::new(origin);
                    hop.earlier.extend(hop.progress.take());
                    attempt = Attempt::Initial;
                    continue;
                }
            };
            // A pinned range is not decoded, so its length bounds the wire too, and
            // says better what is wrong with a body that goes on after it.
            let reader = if expected.is_some_and(|range| range <= cfg.wire_limit.0) {
                reader
            } else {
                decode::bounded(reader, cfg.wire_limit)
            };
            let reader = if sent.decode(head.status) {
                decode::reader(&mut head.headers, reader, progress.connection())
            } else {
                reader
            };
            return Ok(Response {
                hop: hop.clone(),
                status: head.status.into(),
                url: sent.url,
                protocol: head.protocol,
                handshake: head.handshake,
                headers: head.headers,
                redirect_refused,
                body: ResponseBody::Reading(Reading {
                    reader,
                    total: total.alarm(),
                    budget: BodyBudget::new(sent.decoded_limit, expected, cfg.limits.buffered_body),
                }),
            });
        }
    }
}

/// The body as read so far. How it ended is final.
enum ResponseBody {
    Reading(Reading),
    Ended,
    /// What every later read gives as well: whoever reads on after an error
    /// must not take the part it has for the whole.
    Failed(Error),
}

struct Reading {
    reader: Reader,
    total: Alarm,
    budget: BodyBudget,
}

impl Reading {
    /// Read into `out`, which is not empty. Zero is the end of the body, with
    /// nothing missing.
    fn poll(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
        let late = || Poll::Ready(Err(Error::new(ErrorKind::TotalTimeout)));
        if self.total.cutoff().expired() {
            return late();
        }
        let max = self.budget.probe().min(out.len());
        let read = match Pin::new(&mut self.reader).poll_read(cx, &mut out[..max]) {
            Poll::Ready(read) => read.map_err(Error::from_body),
            Poll::Pending if self.total.poll(cx).is_ready() => return late(),
            Poll::Pending => return Poll::Pending,
        };
        let result = read.and_then(|n| {
            self.budget.accept(n).map_err(|failure| match failure {
                BodyFailure::Limit(limit) => Error::limit(limit),
                BodyFailure::Range(reason) => Error::with_source(ErrorKind::Resume, reason),
            })?;
            Ok(n)
        });
        Poll::Ready(within_total(self.total.cutoff(), result))
    }
}

/// Read the body with the methods here or as a reader. A failure that a read
/// reports is final: every later read gives the same one, and never a clean end.
/// A reader's `io::Error` has the [`Error`] as its payload, which `?` gets back.
/// It does not get back one from an `io::Error` that you make of an [`Error`]
/// yourself. The `io::Error` is never `TimedOut`, since reading on would not help.
pub struct Response {
    hop: Hop,
    pub status: StatusCode,
    pub url: Url,
    pub protocol: Protocol,
    /// What the TLS handshake with the origin settled, on the connection that this
    /// response came over: the version, the cipher suite, the group of the key
    /// exchange and more. `None` for `http`, or if a custom connector does not say.
    pub handshake: Option<straumr_tls::tls::HandshakeInfo>,
    pub headers: HeaderMap,
    /// The reason automatic redirect handling stopped at this response, if refused.
    pub redirect_refused: Option<RedirectRefusal>,
    body: ResponseBody,
}
/// Shows the names of the headers and no values.
impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("protocol", &self.protocol)
            .field("handshake", &self.handshake)
            .field("redirect_refused", &self.redirect_refused)
            .field("headers", &crate::request::DebugHeaders(&self.headers))
            .finish_non_exhaustive()
    }
}
impl Response {
    /// Whether the transport has accepted the request body. A successful
    /// response can arrive earlier. This does not prove remote persistence.
    pub fn upload_complete(&self) -> bool {
        self.hop
            .progress
            .as_ref()
            .is_some_and(|progress| progress.upload_complete())
    }
    /// The failures behind which this client made a request of the call again, for
    /// [`Replay::StaleConnection`]. Empty if it had to do that for none, neither for this
    /// request nor for a redirect before it. As [`Error::lost_attempts`]: if one of them is not
    /// [`unprocessed`](Error::unprocessed), the server can have acted on it before the
    /// request that this response answers.
    pub fn lost_attempts(&self) -> &[Error] {
        &self.hop.lost
    }
    /// Read the next portion into a caller-owned buffer, resizing it as needed.
    pub async fn chunk_into(&mut self, data: &mut Vec<u8>) -> Result<usize> {
        data.resize(CHUNK, 0);
        match self.read(data).await {
            Ok(n) => {
                data.truncate(n);
                Ok(n)
            }
            Err(e) => {
                data.clear();
                Err(e.into())
            }
        }
    }

    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let mut data = Vec::new();
        let n = self.chunk_into(&mut data).await?;
        Ok((n != 0).then_some(data))
    }
    pub async fn bytes(mut self) -> Result<Vec<u8>> {
        self.buffer().await
    }
    async fn buffer(&mut self) -> Result<Vec<u8>> {
        if let ResponseBody::Reading(reading) = &mut self.body {
            reading.budget.collecting();
        }
        let mut data = Vec::new();
        self.read_to_end(&mut data).await?;
        Ok(data)
    }
    pub async fn text(mut self) -> Result<String> {
        String::from_utf8(self.buffer().await?).map_err(|e| {
            let valid_up_to = e.utf8_error().valid_up_to();
            let reason = DecodeError::NotUtf8 { valid_up_to };
            self.hop
                .failure(Error::with_source(ErrorKind::Decode, reason))
        })
    }
    pub async fn json<T: serde::de::DeserializeOwned>(mut self) -> Result<T> {
        serde_json::from_slice(&self.buffer().await?).map_err(|e| {
            let reason = InvalidJson::new(&e);
            self.hop
                .failure(Error::with_source(ErrorKind::Json, reason))
        })
    }
}
impl AsyncRead for Response {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        let read = match &mut s.body {
            ResponseBody::Failed(error) => Err(error.clone()),
            ResponseBody::Ended => Ok(0),
            ResponseBody::Reading(_) if out.is_empty() => Ok(0),
            ResponseBody::Reading(reading) => {
                let read = std::task::ready!(reading.poll(cx, out));
                if !matches!(read, Ok(1..)) {
                    // Letting go of the reader ends the exchange. What is known
                    // after that of how much was sent goes into the error once.
                    s.body = ResponseBody::Ended;
                }
                read.map_err(|error| {
                    let error = s.hop.failure(error);
                    s.body = ResponseBody::Failed(error.clone());
                    error
                })
            }
        };
        Poll::Ready(read.map_err(Error::into_read))
    }
}

#[cfg(feature = "blocking")]
impl BlockingClient {
    /// Construct a client. Panics if the configuration is invalid.
    pub fn new(config: Config) -> Self {
        Self::try_new(config).expect("invalid HTTP client configuration")
    }
    /// Construct a blocking client after validating the configuration.
    pub fn try_new(config: Config) -> Result<Self> {
        Client::new(config, Driver::Blocking).map(Self)
    }
    /// As [`Self::new`], for the fetch of a PAC script by straumr-proxy, which the diagnostics are
    /// to tell from the application's own requests.
    #[doc(hidden)]
    pub fn for_pac_script(config: Config) -> Self {
        Client::for_purpose(config, Driver::Blocking, ClientPurpose::PacScript)
            .map(Self)
            .expect("invalid HTTP client configuration")
    }
    pub fn send(&self, r: Request) -> Result<BlockingResponse> {
        block_on(self.0.send(r)).map(BlockingResponse)
    }

    /// The same as part of something that ends at `cutoff`, for a caller that
    /// cannot drop the request while it waits for it. The request ends there
    /// too, the last read of the body included, if its own timeout is not
    /// first. A timeout worked out from the time left would count again what
    /// passes until the request begins.
    ///
    /// The clocks must share a time base according to [`straumr_time::same_time`].
    /// Timers always run on the client's clock.
    pub fn send_within(&self, r: Request, cutoff: &Cutoff) -> Result<BlockingResponse> {
        block_on(self.0.send_within(r, cutoff)).map(BlockingResponse)
    }
}
#[cfg(feature = "blocking")]
impl Default for BlockingClient {
    fn default() -> Self {
        Self::new(Config::default())
    }
}
#[cfg(feature = "blocking")]
pub struct BlockingResponse(Response);
#[cfg(feature = "blocking")]
impl std::ops::Deref for BlockingResponse {
    type Target = Response;
    fn deref(&self) -> &Response {
        &self.0
    }
}
#[cfg(feature = "blocking")]
impl io::Read for BlockingResponse {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        block_on(self.0.read(out))
    }
}
#[cfg(feature = "blocking")]
impl BlockingResponse {
    pub fn chunk_into(&mut self, data: &mut Vec<u8>) -> Result<usize> {
        block_on(self.0.chunk_into(data))
    }
    pub fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        block_on(self.0.chunk())
    }
    pub fn bytes(self) -> Result<Vec<u8>> {
        block_on(self.0.bytes())
    }
    pub fn text(self) -> Result<String> {
        block_on(self.0.text())
    }
    pub fn json<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        block_on(self.0.json())
    }
}

impl Response {
    /// The rest of the body as a stream, which ends after a failure.
    pub fn bytes_stream(self) -> impl futures_lite::Stream<Item = Result<Bytes>> + Send {
        futures_lite::stream::try_unfold(self, |mut response| async move {
            let chunk = response.chunk().await?;
            Ok(chunk.map(|chunk| (Bytes::from(chunk), response)))
        })
    }
}
#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for Response {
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

#[cfg(all(test, feature = "blocking"))]
mod body_tests;

#[cfg(all(test, feature = "blocking"))]
mod clock_tests;

#[cfg(all(test, feature = "tokio"))]
#[tokio::test]
async fn spent_outer_cutoff_preserves_dispatch() {
    let clock = Driver::Tokio.clock();
    let spent = Cutoff::after(Arc::clone(&clock), Duration::ZERO);
    let client = Client::try_tokio(Config::default()).unwrap();
    let request = Request::get("http://127.0.0.1/").unwrap();
    let error = client.send_within(request, &spent).await.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
    assert_eq!(error.dispatch(), Some(crate::Dispatch::NotSent));
}

#[cfg(all(test, feature = "tokio"))]
#[test]
fn send_outside_tokio() {
    let client = Client::try_tokio(Config::default()).unwrap();
    let request = Request::get("http://example.org/").unwrap();
    let origin = request.url.origin();
    let result = futures_lite::future::block_on(client.send(request));
    let Err(error) = result else {
        panic!("request succeeded outside Tokio");
    };
    assert_eq!(error.kind(), ErrorKind::Invalid);
    assert_eq!(error.origin(), Some(&origin));
    assert_eq!(error.dispatch(), Some(crate::Dispatch::NotSent));
    assert!(error.unprocessed());
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(
        source.downcast_ref::<InvalidRequest>(),
        Some(&InvalidRequest::Runtime)
    );
}
