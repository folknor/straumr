mod policy;
use straumr_http_core::h2;
mod pool;

use super::*;
use crate::clock::{Alarm, Cutoff};
use crate::limits::{BODY_BLOCK, BodyBudget, BodyFailure, DEFAULT_REPRESENTATION_LIMIT};
use crate::{
    body::Reader,
    session::{self, Entry, Reservation},
};
#[cfg(feature = "blocking")]
use futures_lite::future::block_on;
use futures_lite::{AsyncRead, AsyncReadExt, future::or};
pub use policy::ReservedHeader;
use policy::{RedirectPolicy, RedirectStep, RequestPolicy, Route};
use pool::{Checkout, Pool, RoutePartition};
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::Arc,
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
///
/// [`Duration::MAX`] turns off any of the times here, in [`IdlePool`], in
/// [`ClientLimits::attempt_delay`](crate::ClientLimits::attempt_delay) and in
/// a [`Request`]. Any other value is a limit, however large.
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
    /// Idle time before TCP probes the peer. A time the system does not take
    /// fails the dial: Linux takes 1 to 32767 seconds. Unix ignores a fraction
    /// of a second.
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
    pub wire_limit: WireBytes,
    pub decode: bool,
    /// Default decoded byte ceiling, overridden by Request::decoded_limit.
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
    /// Check client settings before constructing a client.
    pub fn validate(&self) -> Result<()> {
        if self.limits.origins == 0
            || self.limits.connections == 0
            || self.limits.h2_streams == 0
            || u32::try_from(self.limits.h2_streams).is_err()
            || ![
                self.limits.h2_stream_window,
                self.limits.h2_connection_window,
            ]
            .into_iter()
            .all(|n| (65_535..=h2::frame::MAX_WINDOW).contains(&n))
            || self.limits.h1_read_ahead == 0
            || self.max_connections_per_host == 0
            // Whatever `protocol` asks for: a connector can return HTTP/2.
            || (self
                .ping_interval
                .is_some_and(|interval| straumr_time::limit(interval.get()).is_some())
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
            wire_limit: WireBytes(DEFAULT_REPRESENTATION_LIMIT),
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
    redirects: RedirectPolicy,
}

impl Hop {
    fn stream(&self) -> Option<h2::frame::StreamId> {
        self.pipe.as_ref()?.stream.get().copied()
    }

    fn failure(&self, error: Error) -> Error {
        let dispatch = self
            .pipe
            .as_ref()
            .map_or(Dispatch::NotSent, |p| p.dispatch.failure());
        error
            .at(&self.origin, self.stream())
            .progress(dispatch, self.redirects.followed > 0)
            .after_redirect()
    }
}

#[derive(Clone)]
pub struct Client {
    cfg: Arc<Config>,
    pool: Arc<Pool>,
    driver: Driver,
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
            pool: Arc::new(Pool::new(&cfg)),
            cfg: Arc::new(cfg),
            driver,
        })
    }

    async fn acquire(
        &self,
        host: &OriginHost,
        total: Deadline,
        route: Route,
        origin: &Arc<url::Origin>,
    ) -> Result<Reservation> {
        let cfg = &self.cfg;
        let started = cfg.clock.now_on(self.driver);
        let end = Deadline::after(started, cfg.connect_timeout).min(total);
        let deadline = Cutoff::new(end, cfg.clock.as_ref(), self.driver);
        let url = host.url();
        let partition =
            if matches!(route, Route::Configured(_)) && cfg.connector.path_dependent(url) {
                RoutePartition::Path(url.path().to_owned())
            } else {
                RoutePartition::Shared
            };
        let (ticket, admission) = match self
            .pool
            .checkout(origin, partition, started, &deadline)
            .await?
        {
            Checkout::Reused(r) => return Ok(r),
            Checkout::Dial(ticket, permit) => (ticket, permit),
        };
        let target = Target {
            origin: host.clone(),
            deadline: end,
            address: match route {
                Route::Configured(addr) | Route::Loopback(addr) => addr,
            },
            protocol: cfg.protocol,
            keepalive: cfg.tcp_keepalive.and_then(straumr_time::limit),
            driver: self.driver,
            requirement: RouteRequirement::Any,
        };
        let (connector, resolver): (&dyn Connector, _) = match route {
            Route::Loopback(_) => (&Tcp, None),
            Route::Configured(_) => (cfg.connector.as_ref(), cfg.resolver.as_deref()),
        };
        let transport = connector
            .connect_until(target, cfg.clock.as_ref(), resolver, &cfg.limits)
            .await;
        if Cutoff::new(total, cfg.clock.as_ref(), self.driver).expired() {
            return Err(Error::new(ErrorKind::TotalTimeout));
        }
        let stream = match transport {
            Ok(t) if !deadline.expired() => t,
            Ok(_) => return Err(Error::new(ErrorKind::ConnectTimeout)),
            Err(e) => {
                ticket.failed(cfg.clock.now_on(self.driver), e.clone())?;
                return Err(e);
            }
        };
        let protocol = stream.protocol;
        let (entry, r) = session::spawn(stream, Arc::clone(cfg), self.driver, admission)?;
        ticket.checkin(entry, protocol)?;
        Ok(r)
    }

    pub async fn send(&self, req: Request) -> Result<Response> {
        let end = Deadline::after(
            self.cfg.clock.now_on(self.driver),
            req.timeout.unwrap_or(self.cfg.total_timeout),
        );
        let deadline = Cutoff::new(end, self.cfg.clock.as_ref(), self.driver);
        let mut hop = Hop {
            origin: Arc::new(req.url.origin()),
            pipe: None,
            redirects: RedirectPolicy::new(req.redirects.unwrap_or(self.cfg.redirects)),
        };
        let result = or(self.follow(req, end, &mut hop), async {
            deadline.wait().await;
            Err(Error::new(ErrorKind::TotalTimeout))
        })
        .await;
        result.map_err(|error| hop.failure(error))
    }
    async fn follow(&self, mut req: Request, end: Deadline, hop: &mut Hop) -> Result<Response> {
        let cfg = &self.cfg;
        let deadline = Cutoff::new(end, cfg.clock.as_ref(), self.driver);
        loop {
            let mut admitted = RequestPolicy::admit(req, cfg, hop.redirects.left_origin)?;
            let request = &mut admitted.request;
            // A declared zero is already a complete body on the wire. Prove
            // EOF before acquiring a connection, even with Expect enabled.
            if request.body.length == Some(0) && !request.body.is_empty() {
                let mut reader = std::mem::replace(&mut request.body, Body::empty()).open();
                reader
                    .read(&mut [0])
                    .await
                    .map_err(|_| Error::new(ErrorKind::Upload))?;
                request.expect_continue = false;
            }
            if deadline.expired() {
                return Err(Error::new(ErrorKind::TotalTimeout));
            }
            let sent = admitted.sent();
            let reserve = self
                .acquire(&admitted.host, end, admitted.route, &hop.origin)
                .await?;
            let pipe = Arc::new(session::Pipe::default());
            hop.pipe = Some(Arc::clone(&pipe));
            let (mut head, reader) = reserve
                .start(admitted.request, admitted.host, end, pipe)
                .await?;
            let expected = sent.expected(&head)?;
            let redirect_refused = match hop.redirects.next(&sent, &hop.origin, &mut head)? {
                RedirectStep::Final => None,
                RedirectStep::Refused(reason) => Some(reason),
                RedirectStep::Follow {
                    request,
                    origin,
                    cross_origin,
                } => {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpRedirect {
                        cross_origin
                    });
                    req = request;
                    hop.origin = Arc::new(origin);
                    hop.pipe = None;
                    drop(reader);
                    continue;
                }
            };
            let reader = decode::bounded(reader, cfg.wire_limit);
            let reader = if sent.decode(head.status) {
                decode::reader(&mut head.headers, reader)?
            } else {
                reader
            };
            return Ok(Response {
                origin: Arc::clone(&hop.origin),
                stream: hop.stream(),
                redirected: hop.redirects.followed > 0,
                status: head.status.into(),
                url: sent.url,
                protocol: head.protocol,
                headers: head.headers,
                redirect_refused,
                progress: head.progress,
                reader: Some(reader),
                alarm: Alarm::default(),
                deadline: Cutoff::new(end, Arc::clone(&cfg.clock), self.driver),
                budget: BodyBudget::new(sent.decoded_limit, expected, cfg.limits.buffered_body),
            });
        }
    }
}

pub struct Response {
    origin: Arc<url::Origin>,
    stream: Option<h2::frame::StreamId>,
    redirected: bool,
    pub status: StatusCode,
    pub url: Url,
    pub protocol: Protocol,
    pub headers: HeaderMap,
    /// The reason automatic redirect handling stopped at this response, if refused.
    pub redirect_refused: Option<RedirectRefusal>,
    progress: Arc<session::Progress>,
    reader: Option<Reader>,
    deadline: Cutoff<Arc<dyn Clock>>,
    alarm: Alarm,
    budget: BodyBudget,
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
    fn failure(&self, error: Error) -> Error {
        error
            .at(&self.origin, self.stream)
            .progress(self.progress.failure(), self.redirected)
    }

    /// Whether the transport has accepted the request body. A successful
    /// response can arrive earlier. This does not prove remote persistence.
    pub fn upload_complete(&self) -> bool {
        self.progress
            .upload_complete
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
        self.budget.collecting();
        let mut data = Vec::new();
        self.read_to_end(&mut data).await?;
        Ok(data)
    }
    pub async fn text(mut self) -> Result<String> {
        String::from_utf8(self.buffer().await?)
            .map_err(|_| self.failure(Error::new(ErrorKind::Decode)))
    }
    pub async fn json<T: serde::de::DeserializeOwned>(mut self) -> Result<T> {
        serde_json::from_slice(&self.buffer().await?)
            .map_err(|_| self.failure(Error::new(ErrorKind::Json)))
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
            .map_err(|error| io::Error::other(s.failure(error)))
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
        let max = self.budget.probe().min(out.len());
        let n = match Pin::new(reader).poll_read(cx, &mut out[..max]) {
            Poll::Ready(Ok(n)) => n,
            Poll::Pending if self.deadline.poll(&mut self.alarm, cx).is_ready() => {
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
        if let Err(failure) = self.budget.accept(n) {
            self.reader = None;
            return Poll::Ready(Err(Error::new(match failure {
                BodyFailure::Limit => ErrorKind::Limit,
                BodyFailure::Short | BodyFailure::Over => ErrorKind::Resume,
            })));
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
    use std::sync::Mutex;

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
