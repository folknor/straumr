use super::*;
use crate::clock::Deadline;
use crate::limits::{BODY_BLOCK, DEFAULT_REPRESENTATION_LIMIT, STREAMS};
use crate::{
    body::Reader,
    session::{self, Entry, Reservation},
};
#[cfg(feature = "blocking")]
use futures_lite::future::block_on;
use futures_lite::{AsyncRead, AsyncReadExt, future::or};
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

#[derive(Debug, Default, Clone, Copy)]
pub enum Redirect {
    #[default]
    Manual,
    SameOrigin(NonZeroUsize),
    Follow(NonZeroUsize),
}
/// Why automatic redirect handling returned the redirect response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectRefusal {
    /// The destination has a different origin and the policy is same-origin only.
    CrossOrigin,
    /// Following to a different origin would forward the request body.
    CrossOriginBody,
    /// Following requires replaying a body that can only be sent once.
    UnreplayableBody,
}

fn can_forward_cross_origin(value: &HeaderValue) -> bool {
    !value.is_sensitive()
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

/// A strictly positive duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonZeroDuration(Duration);

impl NonZeroDuration {
    pub const fn new(duration: Duration) -> Option<Self> {
        if duration.is_zero() {
            None
        } else {
            Some(Self(duration))
        }
    }

    pub const fn get(self) -> Duration {
        self.0
    }
}

/// Retention policy for idle pooled connections.
#[derive(Debug, Clone, Copy)]
pub struct IdlePool {
    pub timeout: NonZeroDuration,
    pub max_per_host: NonZeroUsize,
}

/// Pool, connector and timeout policy shared by clones. The total deadline
/// spans queueing, DNS, redirects, headers and the last read of the body.
#[derive(Clone)]
pub struct Config {
    pub limits: crate::ClientLimits,
    pub clock: Arc<dyn Clock>,
    pub protocol: Protocol,
    pub connect_timeout: Duration,
    pub head_timeout: Duration,
    pub idle_timeout: Duration,
    pub total_timeout: Duration,
    pub continue_timeout: Duration,
    pub tcp_keepalive: Option<Duration>,
    pub ping_interval: Option<NonZeroDuration>,
    pub ping_timeout: Duration,
    /// Idle connection retention. Set to `None` to disable reuse.
    pub idle_pool: Option<IdlePool>,
    pub max_connections_per_host: usize,
    pub addresses: HashMap<String, SocketAddr>,
    pub connector: Arc<dyn Connector>,
    /// Override address lookup for direct connections. Address pins take precedence.
    pub resolver: Option<Arc<dyn Resolver>>,
    pub redirects: Redirect,
    pub scheme_policy: SchemePolicy,
    /// Limit representation bytes before content decoding.
    pub wire_limit: u64,
    pub decode: bool,
    pub body_limit: u64,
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
            .field("scheme_policy", &self.scheme_policy)
            .field("wire_limit", &self.wire_limit)
            .field("decode", &self.decode)
            .field("body_limit", &self.body_limit)
            .finish_non_exhaustive()
    }
}
impl Config {
    fn address_for(&self, url: &Url) -> Result<Option<SocketAddr>> {
        Ok(self
            .addresses
            .get(url.host_str().ok_or(Error::new(ErrorKind::Invalid))?)
            .copied())
    }

    /// Check client settings before constructing a client.
    pub fn validate(&self) -> Result<()> {
        if self.limits.origins == 0
            || self.limits.connections == 0
            || !(1..=STREAMS).contains(&self.limits.h2_streams)
            || self.limits.h1_read_ahead == 0
            || self.max_connections_per_host == 0
            || (self.protocol == Protocol::Http2
                && self.ping_interval.is_some()
                && self.ping_timeout.is_zero())
        {
            return Err(Error::new(ErrorKind::Invalid));
        }
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        let secs = Duration::from_secs;
        Self {
            limits: crate::ClientLimits::default(),
            clock: Arc::new(SystemClock),
            protocol: Protocol::Http1,
            connect_timeout: crate::socket::DEFAULT_CONNECT_TIMEOUT,
            head_timeout: secs(120),
            idle_timeout: secs(30),
            total_timeout: secs(600),
            continue_timeout: secs(1),
            tcp_keepalive: Some(crate::socket::DEFAULT_TCP_KEEPALIVE),
            ping_interval: NonZeroDuration::new(secs(30)),
            ping_timeout: secs(10),
            idle_pool: Some(IdlePool {
                timeout: NonZeroDuration::new(secs(60)).unwrap(),
                max_per_host: NonZeroUsize::new(8).unwrap(),
            }),
            max_connections_per_host: 64,
            addresses: HashMap::new(),
            connector: Arc::new(Direct::default()),
            resolver: None,
            redirects: Redirect::Manual,
            scheme_policy: SchemePolicy::Any,
            wire_limit: DEFAULT_REPRESENTATION_LIMIT,
            decode: true,
            body_limit: DEFAULT_REPRESENTATION_LIMIT,
            user_agent: None,
        }
    }
}
// Keep the current hop visible to the total deadline, even while the
// request itself is owned by the connection task.
struct Hop {
    origin: Arc<url::Origin>,
    pipe: Option<Arc<session::Pipe>>,
    redirects: usize,
}

impl Hop {
    fn stream(&self) -> Option<h2::frame::StreamId> {
        self.pipe.as_ref()?.stream.get().copied()
    }

    fn failure(&self, error: Error) -> Error {
        let mut error = error.at(&self.origin, self.stream());
        // Until handoff, even a custom connector's failure is known to
        // precede dispatch. After handoff only the session can say so.
        if self.pipe.is_none() {
            error = error.unprocessed();
        }
        if self.redirects > 0 {
            error.after_redirect()
        } else {
            error
        }
    }
}

#[derive(Default)]
struct Origin {
    connections: Vec<(Option<String>, Entry)>,
    negotiated_h1: bool,
    dialing: usize,
    gate: Arc<async_lock::Mutex<()>>,
    failure: Option<(Instant, Option<String>, Error)>,
}
// A poisoned pool rejects future admissions. Its topology and admission
// counts must remain consistent with the independently running pumps.
type Pool = Arc<Mutex<HashMap<String, Origin>>>;
struct Dial(Pool, String);
impl Drop for Dial {
    fn drop(&mut self) {
        // A poisoned pool may be the reason we are already unwinding. Cleanup
        // still releases this dial's admission slot without a second panic.
        let mut pool = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = pool.get_mut(&self.1) {
            p.dialing -= 1;
        }
    }
}
#[derive(Clone)]
pub struct Client {
    cfg: Arc<Config>,
    pool: Pool,
    driver: Driver,
    admission: Arc<async_lock::Semaphore>,
}
#[cfg(feature = "blocking")]
#[derive(Clone)]
pub struct BlockingClient(Client);

impl Client {
    #[cfg(feature = "tokio")]
    /// Construct a client. Panics if the configuration is invalid.
    pub fn tokio(cfg: Config) -> Self {
        Self::try_tokio(cfg).expect("invalid HTTP client configuration")
    }
    /// Construct a Tokio client after validating the configuration.
    #[cfg(feature = "tokio")]
    pub fn try_tokio(cfg: Config) -> Result<Self> {
        Self::new(cfg, Driver::Tokio)
    }
    fn new(cfg: Config, driver: Driver) -> Result<Self> {
        cfg.validate()?;
        Ok(Self {
            admission: Arc::new(async_lock::Semaphore::new(cfg.limits.connections)),
            cfg: Arc::new(cfg),
            pool: Pool::default(),
            driver,
        })
    }

    async fn acquire(
        &self,
        url: &Url,
        total: Instant,
        local: Option<SocketAddr>,
        origin: &url::Origin,
    ) -> Result<Reservation> {
        let cfg = &self.cfg;
        let key = origin.ascii_serialization();
        let started = self.cfg.clock.now_on(self.driver);
        let end = after(started, cfg.connect_timeout).min(total);
        let deadline = Deadline::new(end, cfg.clock.as_ref(), self.driver);
        let partition =
            (local.is_none() && cfg.connector.path_dependent(url)).then(|| url.path().to_owned());
        let (gate, serialize, evicted) = {
            let mut pool = self
                .pool
                .lock()
                .map_err(|_| Error::new(ErrorKind::Transport))?;
            let before = pool.len();
            if pool.len() >= cfg.limits.origins && !pool.contains_key(&key) {
                // Each in-flight acquisition holds a gate clone until it
                // leaves acquire, keeping its origin alive across awaits.
                pool.retain(|_, p| {
                    p.dialing != 0
                        || Arc::strong_count(&p.gate) > 1
                        || p.connections.iter().any(|(_, c)| !c.closed() && !c.idle())
                });
                if pool.len() >= cfg.limits.origins {
                    return Err(Error::new(ErrorKind::OriginLimit));
                }
            }
            let evicted = before - pool.len();
            let p = pool.entry(key.clone()).or_default();
            (
                std::sync::Arc::<_>::clone(&p.gate),
                !p.negotiated_h1,
                evicted,
            )
        };
        if evicted > 0 {
            straumr_diagnostics::report!(straumr_diagnostics::Event::HttpOriginsEvicted {
                count: evicted
            });
        }
        let _lock = if cfg.protocol == Protocol::Http2 && serialize {
            Some(
                deadline
                    .race(
                        async { Ok(gate.lock().await) },
                        Error::new(ErrorKind::ConnectTimeout),
                    )
                    .await?,
            )
        } else {
            None
        };
        {
            let mut pool = self
                .pool
                .lock()
                .map_err(|_| Error::new(ErrorKind::Transport))?;
            let p = pool.get_mut(&key).ok_or(Error::new(ErrorKind::NotSent))?;
            // Reusing pooled entries and removing idle entries both require this
            // lock. A newly dialed entry takes its first permit before insertion.
            // The session can release permits while we hold the lock.
            let max_idle = cfg.idle_pool.map_or(0, |pool| pool.max_per_host.get());
            let mut idle = 0;
            p.connections.retain(|(_, c)| {
                if c.closed() {
                    return false;
                }
                if c.idle() {
                    idle += 1;
                    idle <= max_idle
                } else {
                    true
                }
            });
            if cfg.idle_pool.is_some()
                && let Some(r) = p
                    .connections
                    .iter()
                    .filter(|(k, _)| *k == partition)
                    .find_map(|(_, c)| c.reserve())
            {
                return Ok(r);
            }
            if p.failure
                .as_ref()
                .is_some_and(|(when, _, _)| *when < started)
            {
                p.failure = None;
            }
            if let Some((when, k, e)) = &p.failure
                && *when >= started
                && *k == partition
            {
                let e = e.clone();
                drop(pool);
                straumr_diagnostics::report!(straumr_diagnostics::Event::HttpDialFailureReused);
                return Err(e);
            }
            if p.connections.len() + p.dialing >= cfg.max_connections_per_host
                && let Some(i) = p.connections.iter().position(|(_, c)| c.idle())
            {
                p.connections.swap_remove(i);
            }
            if p.connections.len() + p.dialing >= cfg.max_connections_per_host {
                return Err(Error::new(ErrorKind::NotSent));
            }
            p.dialing += 1;
        }
        let _dial = Dial(std::sync::Arc::<_>::clone(&self.pool), key.clone());
        let admission = if let Some(permit) = self.admission.try_acquire_arc() {
            permit
        } else {
            {
                let mut pool = self
                    .pool
                    .lock()
                    .map_err(|_| Error::new(ErrorKind::Transport))?;
                let victim = pool.values_mut().find_map(|origin| {
                    let index = origin
                        .connections
                        .iter()
                        .position(|(_, entry)| entry.idle())?;
                    Some(origin.connections.swap_remove(index))
                });
                victim.ok_or(Error::new(ErrorKind::NotSent))?;
            }
            deadline
                .race(
                    async { Ok(self.admission.acquire_arc().await) },
                    Error::new(ErrorKind::ConnectTimeout),
                )
                .await?
        };
        let target = Target {
            url: url.clone(),
            deadline: end,
            address: local.or(cfg.address_for(url)?),
            protocol: cfg.protocol,
            keepalive: cfg.tcp_keepalive,
            driver: self.driver,
            tunnel: false,
        };
        let transport = deadline
            .race(
                async {
                    if local.is_some() {
                        Tcp.connect(target).await
                    } else {
                        cfg.connector
                            .connect_with_resolver(target, cfg.resolver.clone())
                            .await
                    }
                },
                Error::new(ErrorKind::ConnectTimeout),
            )
            .await;
        if Deadline::new(total, cfg.clock.as_ref(), self.driver).expired() {
            return Err(Error::new(ErrorKind::TotalTimeout));
        }
        let stream = match transport {
            Ok(t) if !deadline.expired() => t,
            Ok(_) => return Err(Error::new(ErrorKind::ConnectTimeout)),
            Err(e) => {
                straumr_diagnostics::report!(straumr_diagnostics::Event::HttpDialFailed);
                if let Some(p) = self
                    .pool
                    .lock()
                    .map_err(|_| Error::new(ErrorKind::Transport))?
                    .get_mut(&key)
                {
                    p.failure = Some((self.cfg.clock.now_on(self.driver), partition, e.clone()));
                }
                return Err(e);
            }
        };
        let is_h1 = stream.protocol == Protocol::Http1;
        let (entry, r) = session::spawn(stream, Arc::clone(cfg), self.driver, admission)?;
        let mut pool = self
            .pool
            .lock()
            .map_err(|_| Error::new(ErrorKind::Transport))?;
        let p = pool.get_mut(&key).ok_or(Error::new(ErrorKind::NotSent))?;
        p.negotiated_h1 = is_h1;
        p.connections.push((partition, entry));
        Ok(r)
    }

    pub async fn send(&self, req: Request) -> Result<Response> {
        let end = after(
            self.cfg.clock.now_on(self.driver),
            req.timeout.unwrap_or(self.cfg.total_timeout),
        );
        let deadline = Deadline::new(end, self.cfg.clock.as_ref(), self.driver);
        let mut hop = Hop {
            origin: Arc::new(req.url.origin()),
            pipe: None,
            redirects: 0,
        };
        let result = or(self.follow(req, end, &mut hop), async {
            deadline.timer().await;
            Err(Error::new(ErrorKind::TotalTimeout))
        })
        .await;
        result.map_err(|error| hop.failure(error))
    }
    async fn follow(&self, mut req: Request, end: Instant, hop: &mut Hop) -> Result<Response> {
        let cfg = &self.cfg;
        let redirects = req.redirects.unwrap_or(cfg.redirects);
        let mut left_origin = false;
        let deadline = Deadline::new(end, cfg.clock.as_ref(), self.driver);
        loop {
            req.url.set_fragment(None);
            if !matches!(req.url.scheme(), "http" | "https")
                || !req.url.username().is_empty()
                || req.url.password().is_some()
                || cfg.scheme_policy == SchemePolicy::HttpsOnly && req.url.scheme() != "https"
                || req.method == Method::CONNECT
            {
                return Err(Error::new(ErrorKind::Invalid));
            }
            if req.headers.keys().any(|n| {
                let name = n.as_str();
                straumr_http_core::fields::is_h1_managed_field(name)
                    || matches!(name, "host" | "expect" | "proxy-authorization")
            }) {
                return Err(Error::new(ErrorKind::Invalid));
            }
            let local = if cfg.scheme_policy == SchemePolicy::HttpsOrLoopback
                && req.url.scheme() == "http"
            {
                let ip = match req.url.host() {
                    Some(url::Host::Domain("localhost")) => std::net::Ipv4Addr::LOCALHOST.into(),
                    Some(url::Host::Ipv4(ip)) if ip.is_loopback() => ip.into(),
                    Some(url::Host::Ipv6(ip)) if ip.is_loopback() => ip.into(),
                    _ => return Err(Error::new(ErrorKind::Invalid)),
                };
                let addr = cfg.address_for(&req.url)?.unwrap_or(SocketAddr::new(
                    ip,
                    req.url
                        .port_or_known_default()
                        .ok_or(Error::new(ErrorKind::Invalid))?,
                ));
                if !addr.ip().is_loopback() {
                    return Err(Error::new(ErrorKind::Invalid));
                }
                Some(addr)
            } else {
                None
            };
            if let Some(agent) = &cfg.user_agent
                && (!left_origin || can_forward_cross_origin(agent))
            {
                req.headers.entry(USER_AGENT).or_insert(agent.clone());
            }
            let range = req.headers.contains_key(RANGE);
            if cfg.decode && !range {
                req.headers
                    .entry(ACCEPT_ENCODING)
                    .or_insert(HeaderValue::from_static(decode::ACCEPTED_CODINGS));
            }
            if req.headers.len() > cfg.limits.request_fields
                || req.url.as_str().len() > cfg.limits.url_bytes
                || req
                    .headers
                    .iter()
                    .map(|(k, v)| k.as_str().len() + v.len() + 32)
                    .sum::<usize>()
                    > cfg.limits.request_field_bytes
            {
                return Err(Error::new(ErrorKind::Limit));
            }
            if let Some(pin) = &req.resume {
                pin.validate(&req)?;
            }
            // A declared zero is already a complete body on the wire. Prove
            // EOF before acquiring a connection, even with Expect enabled.
            if req.body.length == Some(0) && !req.body.is_empty() {
                let mut reader = std::mem::replace(&mut req.body, Body::empty()).open();
                reader
                    .read(&mut [0])
                    .await
                    .map_err(|_| Error::new(ErrorKind::Upload))?;
                req.expect_continue = false;
            }
            let limit = req.limit.unwrap_or(cfg.body_limit);
            let method = req.method.clone();
            let url = req.url.clone();
            let retry = req.body.replay();
            let empty = req.body.is_empty();

            let expect_continue = req.expect_continue;
            let pin = req.resume.clone();
            let head_timeout = req.head_timeout;
            if deadline.expired() {
                return Err(Error::new(ErrorKind::TotalTimeout));
            }
            let reserve = self.acquire(&url, end, local, &hop.origin).await?;
            let pipe = Arc::new(session::Pipe::default());
            hop.pipe = Some(Arc::clone(&pipe));
            let (mut head, reader) = reserve.start(req, end, pipe).await?;
            let mut headers = std::mem::take(&mut head.request_headers);
            let expected =
                resume::check(pin.as_ref(), &headers, head.status.as_u16(), &head.headers)?;
            let status = head.status.as_u16();
            let target = if !matches!(redirects, Redirect::Manual)
                && straumr_http_core::status::is_redirect(status)
            {
                let locations = head.headers.get_all(LOCATION);
                let mut locations = locations.iter();
                let target = locations.next();
                if locations.next().is_some() {
                    return Err(Error::new(ErrorKind::Redirect));
                }
                target
            } else {
                None
            };
            let mut redirect_refused = None;
            if let Some(location) = target {
                let new = url
                    .join(
                        location
                            .to_str()
                            .map_err(|_| Error::new(ErrorKind::Redirect))?,
                    )
                    .map_err(|_| Error::new(ErrorKind::Redirect))?;
                let origin = new.origin();
                let cross = origin != *hop.origin;
                let rewrite = status == 303 && method != Method::HEAD
                    || matches!(status, 301 | 302) && method == Method::POST;
                if cross && matches!(redirects, Redirect::SameOrigin(_)) {
                    redirect_refused = Some(RedirectRefusal::CrossOrigin);
                } else if cross && !empty && !rewrite {
                    redirect_refused = Some(RedirectRefusal::CrossOriginBody);
                } else if !rewrite && retry.is_none() {
                    redirect_refused = Some(RedirectRefusal::UnreplayableBody);
                } else {
                    let cap = match redirects {
                        Redirect::Follow(n) | Redirect::SameOrigin(n) => n.get(),
                        Redirect::Manual => 0,
                    };
                    if hop.redirects >= cap || url.scheme() == "https" && new.scheme() != "https" {
                        return Err(Error::new(ErrorKind::Redirect));
                    }
                    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpRedirect {
                        cross_origin: cross
                    });
                    if cross {
                        left_origin = true;
                        let mut clean = HeaderMap::new();
                        for k in [ACCEPT, ACCEPT_LANGUAGE, ACCEPT_ENCODING, USER_AGENT] {
                            if let Some(v) = headers.get(&k)
                                && can_forward_cross_origin(v)
                            {
                                clean.insert(k, v.clone());
                            }
                        }
                        headers = clean;
                    }
                    if rewrite {
                        for name in [
                            CONTENT_TYPE,
                            CONTENT_ENCODING,
                            CONTENT_RANGE,
                            CONTENT_LANGUAGE,
                            CONTENT_LOCATION,
                        ] {
                            headers.remove(name);
                        }
                    }
                    req = Request {
                        url: new,
                        method: if rewrite { Method::GET } else { method },
                        headers,
                        body: if rewrite {
                            Body::empty()
                        } else {
                            retry.ok_or(Error::new(ErrorKind::Redirect))?
                        },
                        expect_continue: !rewrite && expect_continue,
                        timeout: None,
                        head_timeout,
                        resume: None,
                        redirects: None,
                        limit: Some(limit),
                    };
                    *hop = Hop {
                        origin: Arc::new(origin),
                        pipe: None,
                        redirects: hop.redirects + 1,
                    };
                    drop(reader);
                    continue;
                }
            }
            let reader = decode::bounded(reader, cfg.wire_limit);
            let reader = if cfg.decode
                && !range
                && method != Method::HEAD
                && straumr_http_core::status::has_complete_representation(status)
            {
                decode::reader(&mut head.headers, reader)?
            } else {
                reader
            };
            return Ok(Response {
                origin: Arc::clone(&hop.origin),
                stream: hop.stream(),
                status: head.status,
                url,
                protocol: head.protocol,
                headers: head.headers,
                redirect_refused,
                upload_complete: head.upload_complete,
                reader: Some(reader),
                timer: deadline.timer(),
                deadline: Deadline::new(end, Arc::clone(&cfg.clock), self.driver),
                left: limit,
                expected,
                buffered_body: cfg.limits.buffered_body,
            });
        }
    }
}

pub struct Response {
    origin: Arc<url::Origin>,
    stream: Option<h2::frame::StreamId>,
    pub status: StatusCode,
    pub url: Url,
    pub protocol: Protocol,
    pub headers: HeaderMap,
    /// The reason automatic redirect handling stopped at this response, if refused.
    pub redirect_refused: Option<RedirectRefusal>,
    upload_complete: Arc<std::sync::atomic::AtomicBool>,
    reader: Option<Reader>,
    deadline: Deadline<Arc<dyn Clock>>,
    timer: crate::clock::Sleep,
    left: u64,
    expected: Option<u64>,
    buffered_body: u64,
}
impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("protocol", &self.protocol)
            .field("redirect_refused", &self.redirect_refused)
            .field("headers", &crate::request::DebugHeaders(&self.headers))
            .finish_non_exhaustive()
    }
}
impl Response {
    /// Whether the transport has accepted the request body. A successful
    /// response can arrive earlier. This does not prove remote persistence.
    pub fn upload_complete(&self) -> bool {
        self.upload_complete
            .load(std::sync::atomic::Ordering::SeqCst)
    }
    /// Read the next portion into a caller-owned buffer, resizing it as needed.
    pub async fn chunk_into(&mut self, data: &mut Vec<u8>) -> Result<usize> {
        data.resize(BODY_BLOCK, 0);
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
        self.left = self.left.min(self.buffered_body);
        let mut data = Vec::new();
        self.read_to_end(&mut data).await?;
        Ok(data)
    }
    pub async fn text(mut self) -> Result<String> {
        String::from_utf8(self.buffer().await?)
            .map_err(|_| Error::new(ErrorKind::Decode).at(&self.origin, self.stream))
    }
    pub async fn json<T: serde::de::DeserializeOwned>(mut self) -> Result<T> {
        serde_json::from_slice(&self.buffer().await?)
            .map_err(|_| Error::new(ErrorKind::Json).at(&self.origin, self.stream))
    }
}
impl AsyncRead for Response {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        s.poll_body(cx, out)
            .map_err(|error| io::Error::other(error.at(&s.origin, s.stream)))
    }
}

impl Response {
    fn poll_body(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
        if out.is_empty() || self.reader.is_none() {
            return Poll::Ready(Ok(0));
        }
        if self.deadline.expired() {
            self.reader = None;
            return Poll::Ready(Err(Error::new(ErrorKind::TotalTimeout)));
        }
        let reader = self.reader.as_mut().unwrap();
        let remaining = self
            .left
            .min(self.expected.unwrap_or(u64::MAX))
            .saturating_add(1);
        let max = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(BODY_BLOCK)
            .min(out.len());
        let n = match Pin::new(reader).poll_read(cx, &mut out[..max]) {
            Poll::Ready(Ok(n)) => n,
            Poll::Pending if self.timer.as_mut().poll(cx).is_ready() => {
                self.reader = None;
                return Poll::Ready(Err(Error::new(ErrorKind::TotalTimeout)));
            }
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.reader = None;
                return Poll::Ready(Err(e.into()));
            }
        };
        if n == 0 {
            self.reader = None;
        }
        if n as u64 > self.left {
            self.reader = None;
            return Poll::Ready(Err(Error::new(ErrorKind::Limit)));
        }
        self.left -= n as u64;
        if let Some(left) = &mut self.expected {
            if n == 0 && *left != 0 || n as u64 > *left {
                self.reader = None;
                return Poll::Ready(Err(Error::new(ErrorKind::Resume)));
            }
            *left -= n as u64;
        }
        Poll::Ready(Ok(n))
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
    pub fn send(&self, r: Request) -> Result<BlockingResponse> {
        block_on(self.0.send(r)).map(BlockingResponse)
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
    pub fn bytes_stream(self) -> impl futures_lite::Stream<Item = Result<Bytes>> + Send {
        futures_lite::stream::unfold(self, |mut response| async move {
            match response.chunk().await {
                Ok(Some(chunk)) => Some((Ok(Bytes::from(chunk)), response)),
                Ok(None) => None,
                Err(e) => Some((Err(e), response)),
            }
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
mod clock_tests {
    use super::*;

    struct TestClock {
        time: Arc<Mutex<Instant>>,
        armed: Arc<Mutex<Vec<Instant>>>,
    }
    impl Clock for TestClock {
        fn now(&self) -> Instant {
            *self.time.lock().unwrap()
        }

        fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            self.armed.lock().unwrap().push(deadline);
            let time = Arc::clone(&self.time);
            Box::pin(async move {
                *time.lock().unwrap() = deadline;
            })
        }
    }

    #[test]
    fn request_deadline_uses_supplied_clock_and_wakeup() {
        let armed = Arc::new(Mutex::new(Vec::new()));
        let time = Instant::now();
        let cfg = Config {
            clock: Arc::new(TestClock {
                time: Arc::new(Mutex::new(time)),
                armed: Arc::clone(&armed),
            }),
            total_timeout: Duration::from_secs(2),
            ..Config::default()
        };
        let client = Client::new(cfg, Driver::Blocking).unwrap();
        let request = Request::new(Method::GET, "http://127.0.0.1/").unwrap();
        assert!(matches!(
            block_on(client.send(request)),
            Err(e) if e.kind() == ErrorKind::TotalTimeout
        ));
        assert!(
            armed
                .lock()
                .unwrap()
                .contains(&(time + Duration::from_secs(2)))
        );
    }
}
