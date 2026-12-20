use super::*;
use crate::{
    body::Reader,
    session::{self, Entry, Reservation},
};
use futures_lite::{
    AsyncRead, AsyncReadExt,
    future::{block_on, or},
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

#[derive(Default, Clone, Copy)]
pub enum Redirect {
    #[default]
    Manual,
    SameOrigin(usize),
    Follow(usize),
}
/// Pool, connector and timeout policy shared by clones. The total deadline
/// spans queueing, DNS, redirects, headers and the last read of the body.
#[derive(Clone)]
pub struct Config {
    pub clock: Arc<dyn Clock>,
    pub protocol: Protocol,
    pub connect_timeout: Duration,
    pub head_timeout: Duration,
    pub idle_timeout: Duration,
    pub total_timeout: Duration,
    pub continue_timeout: Duration,
    pub tcp_keepalive: Option<Duration>,
    pub ping_interval: Option<Duration>,
    pub ping_timeout: Duration,
    pub pool_idle: Duration,
    pub max_idle_per_host: usize,
    pub max_connections_per_host: usize,
    pub addresses: HashMap<String, SocketAddr>,
    pub connector: Arc<dyn Connector>,
    pub redirects: Redirect,
    pub https_only: bool,
    /// Require HTTPS except for direct, pinned loopback HTTP.
    pub https_or_loopback: bool,
    /// Limit representation bytes before content decoding.
    pub wire_limit: u64,
    pub decode: bool,
    pub body_limit: u64,
    pub user_agent: Option<HeaderValue>,
}
impl Default for Config {
    fn default() -> Self {
        let secs = Duration::from_secs;
        Self {
            clock: Arc::new(SystemClock),
            protocol: Protocol::Http1,
            connect_timeout: crate::socket::DEFAULT_CONNECT_TIMEOUT,
            head_timeout: secs(120),
            idle_timeout: secs(30),
            total_timeout: secs(600),
            continue_timeout: secs(1),
            tcp_keepalive: Some(crate::socket::DEFAULT_TCP_KEEPALIVE),
            ping_interval: Some(secs(30)),
            ping_timeout: secs(10),
            pool_idle: secs(60),
            max_idle_per_host: 8,
            max_connections_per_host: 64,
            addresses: HashMap::new(),
            connector: Arc::new(Direct::default()),
            redirects: Redirect::Manual,
            https_only: false,
            https_or_loopback: false,
            wire_limit: 2 << 30,
            decode: true,
            body_limit: 2 << 30,
            user_agent: None,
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
type Pool = Arc<Mutex<HashMap<String, Origin>>>;
struct Dial(Pool, String);
impl Drop for Dial {
    fn drop(&mut self) {
        if let Some(p) = self.0.lock().unwrap().get_mut(&self.1) {
            p.dialing -= 1;
        }
    }
}
#[derive(Clone)]
pub struct Client {
    cfg: Arc<Config>,
    pool: Pool,
    driver: Driver,
}
#[derive(Clone)]
pub struct BlockingClient(Client);

async fn until<T>(
    clock: &dyn Clock,
    end: Instant,
    error: Error,
    f: impl Future<Output = Result<T>>,
) -> Result<T> {
    or(
        async {
            clock.sleep_until(end).await;
            Err(error)
        },
        f,
    )
    .await
}
impl Client {
    #[cfg(feature = "tokio")]
    pub fn tokio(cfg: Config) -> Self {
        Self::new(cfg, Driver::Tokio)
    }
    fn new(cfg: Config, driver: Driver) -> Self {
        Self {
            cfg: Arc::new(cfg),
            pool: Pool::default(),
            driver,
        }
    }

    async fn acquire(
        &self,
        url: &Url,
        total: Instant,
        local: Option<SocketAddr>,
    ) -> Result<Reservation> {
        let cfg = &self.cfg;
        let key = url.origin().ascii_serialization();
        let started = self.cfg.clock.now();
        let deadline = after(started, cfg.connect_timeout).min(total);
        let partition =
            (local.is_none() && cfg.connector.path_dependent(url)).then(|| url.path().to_owned());
        let (gate, serialize) = {
            let mut pool = self.pool.lock().unwrap();
            if pool.len() >= 256 && !pool.contains_key(&key) {
                pool.retain(|_, p| {
                    p.dialing != 0
                        || Arc::strong_count(&p.gate) > 1
                        || p.connections.iter().any(|(_, c)| !c.closed() && !c.idle())
                });
                if pool.len() >= 256 {
                    return Err(Error::Limit);
                }
            }
            let p = pool.entry(key.clone()).or_default();
            (std::sync::Arc::<_>::clone(&p.gate), !p.negotiated_h1)
        };
        let _lock = if cfg.protocol == Protocol::Http2 && serialize {
            Some(
                until(cfg.clock.as_ref(), deadline, Error::ConnectTimeout, async {
                    Ok(gate.lock().await)
                })
                .await?,
            )
        } else {
            None
        };
        {
            let mut pool = self.pool.lock().unwrap();
            let p = pool.get_mut(&key).ok_or(Error::NotSent)?;
            let mut idle = 0;
            p.connections.retain(|(_, c)| {
                if c.closed() {
                    return false;
                }
                if c.idle() {
                    idle += 1;
                    idle <= cfg.max_idle_per_host
                } else {
                    true
                }
            });
            if cfg.max_idle_per_host > 0
                && !cfg.pool_idle.is_zero()
                && let Some(r) = p
                    .connections
                    .iter()
                    .filter(|(k, _)| *k == partition)
                    .find_map(|(_, c)| c.reserve())
            {
                return Ok(r);
            }
            if let Some((when, ref k, e)) = p.failure
                && when >= started
                && *k == partition
            {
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
                return Err(Error::NotSent);
            }
            p.dialing += 1;
        }
        let _dial = Dial(std::sync::Arc::<_>::clone(&self.pool), key.clone());
        let target = Target {
            url: url.clone(),
            deadline,
            address: local.or(cfg
                .addresses
                .get(url.host_str().ok_or(Error::Invalid)?)
                .copied()),
            protocol: cfg.protocol,
            keepalive: cfg.tcp_keepalive,
            driver: self.driver,
            tunnel: false,
        };
        let transport = until(cfg.clock.as_ref(), deadline, Error::ConnectTimeout, async {
            if local.is_some() {
                Tcp.connect(target).await
            } else {
                cfg.connector.connect(target).await
            }
        })
        .await;
        if self.cfg.clock.now() >= total {
            return Err(Error::TotalTimeout);
        }
        let stream = match transport {
            Ok(t) if self.cfg.clock.now() < deadline => t,
            Ok(_) => return Err(Error::ConnectTimeout),
            Err(e) => {
                straumr_diagnostics::report!(straumr_diagnostics::Event::HttpDialFailed);
                if let Some(p) = self.pool.lock().unwrap().get_mut(&key) {
                    p.failure = Some((self.cfg.clock.now(), partition, e));
                }
                return Err(e);
            }
        };
        let is_h1 = stream.protocol == Protocol::Http1;
        let (entry, r) = session::spawn(stream, std::sync::Arc::<_>::clone(cfg), self.driver)?;
        let mut pool = self.pool.lock().unwrap();
        let p = pool.get_mut(&key).ok_or(Error::NotSent)?;
        p.negotiated_h1 = is_h1;
        p.connections.push((partition, entry));
        Ok(r)
    }

    pub async fn send(&self, req: Request) -> Result<Response> {
        let end = after(
            self.cfg.clock.now(),
            req.timeout.unwrap_or(self.cfg.total_timeout),
        );
        let mut redirected = false;
        let result = or(self.follow(req, end, &mut redirected), async {
            self.cfg.clock.sleep_until(end).await;
            Err(Error::TotalTimeout)
        })
        .await;
        match result {
            Err(
                Error::Invalid
                | Error::Limit
                | Error::Connect
                | Error::OriginTls
                | Error::ConnectTimeout
                | Error::NotSent
                | Error::Refused,
            ) if redirected => Err(Error::RedirectAfterDispatch),
            result => result,
        }
    }
    async fn follow(
        &self,
        mut req: Request,
        end: Instant,
        redirected: &mut bool,
    ) -> Result<Response> {
        let cfg = &self.cfg;
        let redirects = req.redirects.unwrap_or(cfg.redirects);
        let mut hops = 0;
        let mut left_origin = false;
        loop {
            req.url.set_fragment(None);
            if !matches!(req.url.scheme(), "http" | "https")
                || !req.url.username().is_empty()
                || req.url.password().is_some()
                || cfg.https_only && req.url.scheme() != "https"
                || req.method == Method::CONNECT
            {
                return Err(Error::Invalid);
            }
            if req.headers.keys().any(|n| {
                matches!(
                    n.as_str(),
                    "host"
                        | "content-length"
                        | "connection"
                        | "transfer-encoding"
                        | "expect"
                        | "upgrade"
                        | "proxy-connection"
                        | "proxy-authorization"
                        | "keep-alive"
                        | "te"
                        | "trailer"
                )
            }) {
                return Err(Error::Invalid);
            }
            let local = if cfg.https_or_loopback && req.url.scheme() == "http" {
                let ip = match req.url.host() {
                    Some(url::Host::Domain("localhost")) => std::net::Ipv4Addr::LOCALHOST.into(),
                    Some(url::Host::Ipv4(ip)) if ip.is_loopback() => ip.into(),
                    Some(url::Host::Ipv6(ip)) if ip.is_loopback() => ip.into(),
                    _ => return Err(Error::Invalid),
                };
                let addr = cfg
                    .addresses
                    .get(req.url.host_str().ok_or(Error::Invalid)?)
                    .copied()
                    .unwrap_or(SocketAddr::new(
                        ip,
                        req.url.port_or_known_default().ok_or(Error::Invalid)?,
                    ));
                if !addr.ip().is_loopback() {
                    return Err(Error::Invalid);
                }
                Some(addr)
            } else {
                None
            };
            if req.headers.len() > 2048 {
                return Err(Error::Limit);
            }
            if let Some(agent) = &cfg.user_agent
                && (!left_origin || !agent.is_sensitive())
            {
                req.headers.entry(USER_AGENT).or_insert(agent.clone());
            }
            let range = req.headers.contains_key(RANGE);
            if cfg.decode && !range {
                req.headers
                    .entry(ACCEPT_ENCODING)
                    .or_insert(HeaderValue::from_static("gzip, br, zstd"));
            }
            if req.url.as_str().len() > 65536
                || req
                    .headers
                    .iter()
                    .map(|(k, v)| k.as_str().len() + v.len() + 32)
                    .sum::<usize>()
                    > 65536
            {
                return Err(Error::Limit);
            }
            if let Some(pin) = &req.resume {
                pin.validate(&req)?;
            }
            // A declared zero is already a complete body on the wire. Prove
            // EOF before acquiring a connection, even with Expect enabled.
            if req.body.length == Some(0) && !req.body.is_empty() {
                let mut reader = std::mem::replace(&mut req.body, Body::empty()).open();
                reader.read(&mut [0]).await.map_err(|_| Error::Upload)?;
                req.expect_continue = false;
            }
            let limit = req.limit.unwrap_or(cfg.body_limit);
            let method = req.method.clone();
            let url = req.url.clone();
            let retry = req.body.replay();
            let empty = req.body.is_empty();
            let mut headers = req.headers.clone();
            let expect_continue = req.expect_continue;
            let pin = req.resume.clone();
            let head_timeout = req.head_timeout;
            if self.cfg.clock.now() >= end {
                return Err(Error::TotalTimeout);
            }
            let reserve = self.acquire(&url, end, local).await?;
            let (mut head, reader) = reserve.start(req, end).await?;
            let expected =
                resume::check(pin.as_ref(), &headers, head.status.as_u16(), &head.headers)?;
            let status = head.status.as_u16();
            if !matches!(redirects, Redirect::Manual)
                && head.status.is_redirection()
                && head.headers.get_all(LOCATION).iter().nth(1).is_some()
            {
                return Err(Error::Redirect);
            }
            let target = match redirects {
                Redirect::Manual => None,
                _ if matches!(status, 301 | 302 | 303 | 307 | 308) => head.headers.get(LOCATION),
                _ => None,
            };
            if let Some(location) = target {
                let new = url
                    .join(location.to_str().map_err(|_| Error::Redirect)?)
                    .map_err(|_| Error::Redirect)?;
                let cross = new.origin() != url.origin();
                let rewrite = status == 303 && method != Method::HEAD
                    || matches!(status, 301 | 302) && method == Method::POST;
                let allowed =
                    !cross || !matches!(redirects, Redirect::SameOrigin(_)) && (empty || rewrite);
                if allowed && (rewrite || retry.is_some()) {
                    let cap = match redirects {
                        Redirect::Follow(n) | Redirect::SameOrigin(n) => n,
                        Redirect::Manual => 0,
                    };
                    if hops >= cap || url.scheme() == "https" && new.scheme() != "https" {
                        return Err(Error::Redirect);
                    }
                    hops += 1;
                    *redirected = true;
                    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpRedirect {
                        cross_origin: cross
                    });
                    if cross {
                        left_origin = true;
                        let mut clean = HeaderMap::new();
                        for k in [ACCEPT, ACCEPT_LANGUAGE, ACCEPT_ENCODING, USER_AGENT] {
                            if let Some(v) = headers.get(&k)
                                && !v.is_sensitive()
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
                            retry.ok_or(Error::Redirect)?
                        },
                        expect_continue: !rewrite && expect_continue,
                        timeout: None,
                        head_timeout,
                        resume: None,
                        redirects: None,
                        limit: Some(limit),
                    };
                    drop(reader);
                    continue;
                }
            }
            let reader = decode::bounded(reader, cfg.wire_limit);
            let reader = if cfg.decode
                && !range
                && method != Method::HEAD
                && !matches!(status, 204 | 206 | 304)
            {
                decode::reader(&mut head.headers, reader)?
            } else {
                reader
            };
            return Ok(Response::new(
                head,
                url,
                reader,
                end,
                limit,
                expected,
                &self.cfg.clock,
            ));
        }
    }
}

pub struct Response {
    pub status: StatusCode,
    pub url: Url,
    pub protocol: Protocol,
    pub headers: HeaderMap,
    upload_complete: Arc<std::sync::atomic::AtomicBool>,
    reader: Option<Reader>,
    timer: Pin<Box<dyn Future<Output = ()> + Send>>,
    clock: Arc<dyn Clock>,
    end: Instant,
    left: u64,
    expected: Option<u64>,
}
impl Response {
    fn new(
        head: session::Head,
        url: Url,
        reader: Reader,
        end: Instant,
        left: u64,
        expected: Option<u64>,
        clock: &Arc<dyn Clock>,
    ) -> Self {
        Self {
            status: head.status,
            url,
            protocol: head.protocol,
            headers: head.headers,
            upload_complete: head.upload_complete,
            reader: Some(reader),
            timer: clock.sleep_until(end),
            clock: Arc::clone(clock),
            end,
            left,
            expected,
        }
    }
    /// Whether the transport has accepted the request body. A successful
    /// response can arrive earlier. This does not prove remote persistence.
    pub fn upload_complete(&self) -> bool {
        self.upload_complete
            .load(std::sync::atomic::Ordering::SeqCst)
    }
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let mut data = vec![0; 16384];
        let n = self.read(&mut data).await?;
        data.truncate(n);
        Ok((n != 0).then_some(data))
    }
    pub async fn bytes(mut self) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        self.read_to_end(&mut data).await?;
        Ok(data)
    }
    pub async fn text(self) -> Result<String> {
        String::from_utf8(self.bytes().await?).map_err(|_| Error::Decode)
    }
    pub async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        serde_json::from_slice(&self.bytes().await?).map_err(|_| Error::Json)
    }
}
impl AsyncRead for Response {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if out.is_empty() || s.reader.is_none() {
            return Poll::Ready(Ok(0));
        }
        if s.clock.now() >= s.end || s.timer.as_mut().poll(cx).is_ready() {
            s.reader = None;
            return Poll::Ready(Err(io::Error::other(Error::TotalTimeout)));
        }
        let reader = s.reader.as_mut().unwrap();
        let max = s
            .left
            .min(s.expected.unwrap_or(u64::MAX))
            .saturating_add(1)
            .min(16384)
            .min(out.len() as u64) as usize;
        let n = match std::task::ready!(Pin::new(reader).poll_read(cx, &mut out[..max])) {
            Ok(n) => n,
            Err(e) => {
                s.reader = None;
                return Poll::Ready(Err(e));
            }
        };
        if n == 0 {
            s.reader = None;
        }
        if n as u64 > s.left {
            s.reader = None;
            return Poll::Ready(Err(io::Error::other(Error::Limit)));
        }
        s.left -= n as u64;
        if let Some(left) = &mut s.expected {
            if n == 0 && *left != 0 || n as u64 > *left {
                s.reader = None;
                return Poll::Ready(Err(io::Error::other(Error::Resume)));
            }
            *left -= n as u64;
        }
        Poll::Ready(Ok(n))
    }
}

impl BlockingClient {
    pub fn new(config: Config) -> Self {
        Self(Client::new(config, Driver::Blocking))
    }
    pub fn send(&self, r: Request) -> Result<BlockingResponse> {
        block_on(self.0.send(r)).map(BlockingResponse)
    }
}
impl Default for BlockingClient {
    fn default() -> Self {
        Self::new(Config::default())
    }
}
pub struct BlockingResponse(Response);
impl std::ops::Deref for BlockingResponse {
    type Target = Response;
    fn deref(&self) -> &Response {
        &self.0
    }
}
impl io::Read for BlockingResponse {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        block_on(self.0.read(out))
    }
}
impl BlockingResponse {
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

#[cfg(test)]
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
        let client = Client::new(cfg, Driver::Blocking);
        let request = Request::new(Method::GET, "http://127.0.0.1/").unwrap();
        assert!(matches!(
            block_on(client.send(request)),
            Err(Error::TotalTimeout)
        ));
        assert!(
            armed
                .lock()
                .unwrap()
                .contains(&(time + Duration::from_secs(2)))
        );
    }
}
