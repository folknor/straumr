use super::*;

use std::{
    io,
    time::{Duration, Instant, SystemTime},
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ErrorKind {
    Invalid,
    RandomUnavailable,
    Connect,
    Spawn,
    OriginTls,
    Proxy,
    ProxyTls,
    ProxyAuthenticationRequired,
    ProxyAuthenticationRejected,
    ProxyRefused(u16),
    Socks(u8),
    /// A previous request ran. A later redirect hop failed before its response.
    RedirectAfterDispatch,
    ConnectTimeout,
    IdleTimeout,
    TotalTimeout,
    HeadTimeout,
    PingTimeout,
    /// Admission failed before request encoding.
    NotSent,
    /// Peer REFUSED_STREAM or GOAWAY before any response on this stream.
    Refused,
    Transport,
    Protocol,
    Truncated,
    Upload,
    Redirect,
    Limit,
    OriginLimit,
    Decode,
    Resume,
    Json,
    Reset(u32),
}
#[derive(Debug, Clone)]
pub enum Error {
    Invalid,
    RandomUnavailable,
    Connect,
    Spawn,
    OriginTls,
    Proxy,
    ProxyTls,
    ProxyAuthenticationRequired,
    ProxyAuthenticationRejected,
    ProxyRefused(u16),
    Socks(u8),
    /// A previous request ran. A later redirect hop failed before its response.
    RedirectAfterDispatch,
    ConnectTimeout,
    IdleTimeout,
    TotalTimeout,
    HeadTimeout,
    PingTimeout,
    /// Admission failed before request encoding.
    NotSent,
    /// Peer REFUSED_STREAM or GOAWAY before any response on this stream.
    Refused,
    Transport,
    Protocol,
    Truncated,
    Upload,
    Redirect,
    Limit,
    OriginLimit,
    Decode,
    Resume,
    Json,
    Reset(u32),
    WithSource {
        kind: ErrorKind,
        source: std::sync::Arc<dyn std::error::Error + Send + Sync>,
        origin: Option<String>,
        stream: Option<u32>,
        connect_stage: Option<ConnectStage>,
    },
}
impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        self.kind() == other.kind()
    }
}
impl Eq for Error {}
impl Error {
    pub fn with_source(
        kind: ErrorKind,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::WithSource {
            kind,
            source: std::sync::Arc::new(source),
            origin: None,
            stream: None,
            connect_stage: None,
        }
    }

    /// Attaches a cause and the phase in which connection establishment failed.
    pub fn with_connect_source(
        kind: ErrorKind,
        stage: ConnectStage,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::WithSource {
            kind,
            source: std::sync::Arc::new(source),
            origin: None,
            stream: None,
            connect_stage: Some(stage),
        }
    }

    /// The connection phase, when the producer recorded one.
    pub fn connect_stage(&self) -> Option<ConnectStage> {
        match self {
            Self::WithSource { connect_stage, .. } => *connect_stage,
            _ => None,
        }
    }

    /// Origin associated with a causal error. Excludes credentials, path and query.
    pub fn origin(&self) -> Option<&str> {
        match self {
            Self::WithSource { origin, .. } => origin.as_deref(),
            _ => None,
        }
    }

    pub(crate) fn at_origin(mut self, url: &Url) -> Self {
        if let Self::WithSource { origin, .. } = &mut self
            && origin.is_none()
        {
            *origin = Some(url.origin().ascii_serialization());
        }
        self
    }

    /// HTTP/2 stream associated with a causal error.
    pub fn stream(&self) -> Option<u32> {
        match self {
            Self::WithSource { stream, .. } => *stream,
            _ => None,
        }
    }

    pub(crate) fn on_stream(mut self, id: u32) -> Self {
        if let Self::WithSource { stream, .. } = &mut self {
            *stream = Some(id);
        }
        self
    }

    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Invalid => ErrorKind::Invalid,
            Self::RandomUnavailable => ErrorKind::RandomUnavailable,
            Self::Connect => ErrorKind::Connect,
            Self::Spawn => ErrorKind::Spawn,
            Self::OriginTls => ErrorKind::OriginTls,
            Self::Proxy => ErrorKind::Proxy,
            Self::ProxyTls => ErrorKind::ProxyTls,
            Self::ProxyAuthenticationRequired => ErrorKind::ProxyAuthenticationRequired,
            Self::ProxyAuthenticationRejected => ErrorKind::ProxyAuthenticationRejected,
            Self::ProxyRefused(n) => ErrorKind::ProxyRefused(*n),
            Self::Socks(n) => ErrorKind::Socks(*n),
            Self::RedirectAfterDispatch => ErrorKind::RedirectAfterDispatch,
            Self::ConnectTimeout => ErrorKind::ConnectTimeout,
            Self::IdleTimeout => ErrorKind::IdleTimeout,
            Self::TotalTimeout => ErrorKind::TotalTimeout,
            Self::HeadTimeout => ErrorKind::HeadTimeout,
            Self::PingTimeout => ErrorKind::PingTimeout,
            Self::NotSent => ErrorKind::NotSent,
            Self::Refused => ErrorKind::Refused,
            Self::Transport => ErrorKind::Transport,
            Self::Protocol => ErrorKind::Protocol,
            Self::Truncated => ErrorKind::Truncated,
            Self::Upload => ErrorKind::Upload,
            Self::Redirect => ErrorKind::Redirect,
            Self::Limit => ErrorKind::Limit,
            Self::OriginLimit => ErrorKind::OriginLimit,
            Self::Decode => ErrorKind::Decode,
            Self::Resume => ErrorKind::Resume,
            Self::Json => ErrorKind::Json,
            Self::Reset(n) => ErrorKind::Reset(*n),
            Self::WithSource { kind, .. } => *kind,
        }
    }

    pub(crate) fn before_dispatch(&self) -> bool {
        match self.kind() {
            ErrorKind::Invalid
            | ErrorKind::Connect
            | ErrorKind::Spawn
            | ErrorKind::OriginTls
            | ErrorKind::Proxy
            | ErrorKind::ProxyTls
            | ErrorKind::ProxyRefused(_)
            | ErrorKind::Socks(_)
            | ErrorKind::ConnectTimeout
            | ErrorKind::NotSent
            | ErrorKind::Refused
            | ErrorKind::Limit
            | ErrorKind::OriginLimit => true,
            ErrorKind::RandomUnavailable
            | ErrorKind::ProxyAuthenticationRequired
            | ErrorKind::ProxyAuthenticationRejected
            | ErrorKind::RedirectAfterDispatch
            | ErrorKind::IdleTimeout
            | ErrorKind::TotalTimeout
            | ErrorKind::HeadTimeout
            | ErrorKind::PingTimeout
            | ErrorKind::Transport
            | ErrorKind::Protocol
            | ErrorKind::Truncated
            | ErrorKind::Upload
            | ErrorKind::Redirect
            | ErrorKind::Decode
            | ErrorKind::Resume
            | ErrorKind::Json
            | ErrorKind::Reset(_) => false,
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {:?}", self.kind())
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::WithSource { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        e.get_ref()
            .and_then(|e| e.downcast_ref::<Self>())
            .cloned()
            .unwrap_or_else(|| Self::with_source(ErrorKind::Transport, e))
    }
}
pub type Result<T> = std::result::Result<T, Error>;

/// Request framing and authority come exclusively from the body and URL.
pub struct Request {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Body,
    pub timeout: Option<Duration>,
    pub head_timeout: Option<Duration>,
    pub(crate) resume: Option<resume::Download>,
    pub expect_continue: bool,
    pub redirects: Option<Redirect>,
    pub limit: Option<u64>,
}
pub(crate) struct DebugHeaders<'a>(pub(crate) &'a HeaderMap);

impl std::fmt::Debug for DebugHeaders<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut map = f.debug_map();
        for (name, value) in self.0 {
            if value.is_sensitive()
                || straumr_http_core::fields::is_credential(name.as_str().as_bytes())
            {
                map.entry(name, &"<redacted>");
            } else {
                map.entry(name, value);
            }
        }
        map.finish()
    }
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("headers", &DebugHeaders(&self.headers))
            .finish_non_exhaustive()
    }
}

impl Request {
    pub fn new(method: Method, url: &str) -> Result<Self> {
        let url = Url::parse(url).map_err(|_| Error::Invalid)?;
        Ok(Self {
            method,
            url,
            headers: HeaderMap::new(),
            body: Body::empty(),
            timeout: None,
            head_timeout: None,
            resume: None,
            expect_continue: false,
            redirects: None,
            limit: None,
        })
    }
    pub fn get(url: &str) -> Result<Self> {
        Self::new(Method::GET, url)
    }
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self> {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::Invalid)?;
        let mut value = HeaderValue::from_bytes(value.as_ref()).map_err(|_| Error::Invalid)?;
        value.set_sensitive(straumr_http_core::fields::is_credential(
            name.as_str().as_bytes(),
        ));
        self.headers
            .try_insert(name, value)
            .map_err(|_| Error::Limit)?;
        Ok(self)
    }
    pub fn bearer(self, token: &str) -> Result<Self> {
        self.header("authorization", format!("Bearer {token}"))
    }
    pub fn basic(self, user: &str, password: &str) -> Result<Self> {
        if user.contains(':')
            || user
                .bytes()
                .chain(password.bytes())
                .any(|b| b.is_ascii_control())
        {
            return Err(Error::Invalid);
        }
        use base64::{Engine, engine::general_purpose::STANDARD};
        self.header(
            "authorization",
            format!("Basic {}", STANDARD.encode(format!("{user}:{password}"))),
        )
    }
    pub fn query(mut self, fields: &impl Serialize) -> Result<Self> {
        let q = serde_urlencoded::to_string(fields).map_err(|_| Error::Invalid)?;
        if !q.is_empty() {
            let q = self
                .url
                .query()
                .map_or_else(|| q.clone(), |old| format!("{old}&{q}"));
            self.url.set_query(Some(&q));
        }
        Ok(self)
    }
    pub fn body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }
    pub fn json(self, value: &impl Serialize) -> Result<Self> {
        self.body(Body::bytes(
            serde_json::to_vec(value).map_err(|_| Error::Json)?,
        ))
        .header("content-type", "application/json")
    }
    pub fn form(self, value: &impl Serialize) -> Result<Self> {
        self.body(Body::bytes(
            serde_urlencoded::to_string(value).map_err(|_| Error::Invalid)?,
        ))
        .header("content-type", "application/x-www-form-urlencoded")
    }
    pub fn multipart(self, form: Multipart) -> Result<Self> {
        let (body, content_type) = form.finish()?;
        self.body(body).header("content-type", content_type)
    }
    pub fn range(self, start: u64, end: Option<u64>) -> Result<Self> {
        if end.is_some_and(|n| n < start) {
            return Err(Error::Invalid);
        }
        self.header(
            "range",
            format!(
                "bytes={start}-{}",
                end.map(|v| v.to_string()).unwrap_or_default()
            ),
        )?
        .header("accept-encoding", "identity")
    }
}

pub fn retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let mut values = headers.get_all(RETRY_AFTER).iter();
    let s = values.next()?.to_str().ok()?.trim();
    if values.next().is_some() {
        return None;
    }
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Duration::from_secs(s.parse().ok()?));
    }
    Some(
        (std::time::UNIX_EPOCH + Duration::from_secs(crate::h1::HttpDate::parse_unix_seconds(s)?))
            .duration_since(now)
            .unwrap_or_default(),
    )
}

pub(crate) fn after(now: Instant, duration: Duration) -> Instant {
    // Very large caller budgets saturate to the last instant this clock can
    // represent. Ordinary budgets take only the first checked addition.
    if let Some(end) = now.checked_add(duration) {
        return end;
    }
    let mut lo = Duration::ZERO;
    let mut hi = duration;
    let mut end = now;
    while hi - lo > Duration::from_nanos(1) {
        let mid = lo + (hi - lo) / 2;
        if let Some(time) = now.checked_add(mid) {
            end = time;
            lo = mid;
        } else {
            hi = mid;
        }
    }
    end
}
