use super::*;
use crate::h2::frame::StreamId;

use std::{
    io,
    sync::Arc,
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
    ProxyRefused(StatusCode),
    Socks(SocksReply),
    /// A previous hop ran. The next was never dispatched or the peer
    /// refused it before processing. The source is that hop's [Error].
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
    Reset(h2::ErrorCode),
}

/// A SOCKS refusal code. The proxy adapter receives the reply byte from
/// either SOCKS version, including unrecognised values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksReply {
    GeneralFailure,
    NotAllowed,
    NetworkUnreachable,
    HostUnreachable,
    ConnectionRefused,
    TtlExpired,
    CommandUnsupported,
    AddressTypeUnsupported,
    RequestRejected,
    IdentUnavailable,
    IdentMismatch,
    Other(u8),
}

impl From<u8> for SocksReply {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::GeneralFailure,
            2 => Self::NotAllowed,
            3 => Self::NetworkUnreachable,
            4 => Self::HostUnreachable,
            5 => Self::ConnectionRefused,
            6 => Self::TtlExpired,
            7 => Self::CommandUnsupported,
            8 => Self::AddressTypeUnsupported,
            91 => Self::RequestRejected,
            92 => Self::IdentUnavailable,
            93 => Self::IdentMismatch,
            other => Self::Other(other),
        }
    }
}

/// A client failure. Compare [Self::kind] for classification. The same
/// kind can describe failures on different hops, streams or dispatch paths.
#[derive(Debug, Clone)]
pub struct Error {
    kind: ErrorKind,
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
    origin: Option<Arc<url::Origin>>,
    stream: Option<StreamId>,
    connect_stage: Option<ConnectStage>,
    // Includes a peer refusal before processing even if bytes went out.
    // False also covers ambiguous failures once the session owns a job.
    unprocessed: bool,
}
impl Error {
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            source: None,
            origin: None,
            stream: None,
            connect_stage: None,
            unprocessed: false,
        }
    }

    pub fn with_source(
        kind: ErrorKind,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            source: Some(Arc::new(source)),
            ..Self::new(kind)
        }
    }

    /// Attaches a cause and the phase in which connection establishment failed.
    pub fn with_connect_source(
        kind: ErrorKind,
        stage: ConnectStage,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            connect_stage: Some(stage),
            ..Self::with_source(kind, source).unprocessed()
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The connection phase, when the producer recorded one.
    pub fn connect_stage(&self) -> Option<ConnectStage> {
        self.connect_stage
    }

    /// The failing hop's origin, excluding credentials, path and query.
    pub fn origin(&self) -> Option<&url::Origin> {
        self.origin.as_deref()
    }

    /// The HTTP/2 stream, once assigned. HTTP/1 has no stream identifier.
    pub fn stream(&self) -> Option<StreamId> {
        self.stream
    }

    pub(crate) fn at(mut self, origin: &Arc<url::Origin>, stream: Option<StreamId>) -> Self {
        self.origin = Some(Arc::clone(origin));
        self.stream = stream;
        self
    }

    pub(crate) fn unprocessed(mut self) -> Self {
        self.unprocessed = true;
        self
    }

    pub(crate) fn after_redirect(self) -> Self {
        if !self.unprocessed {
            return self;
        }
        Self {
            origin: self.origin.clone(),
            stream: self.stream,
            ..Self::with_source(ErrorKind::RedirectAfterDispatch, self)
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
        self.source.as_deref().map(|cause| cause as _)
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
        let url = Url::parse(url).map_err(|_| Error::new(ErrorKind::Invalid))?;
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
        let name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::new(ErrorKind::Invalid))?;
        let mut value =
            HeaderValue::from_bytes(value.as_ref()).map_err(|_| Error::new(ErrorKind::Invalid))?;
        value.set_sensitive(straumr_http_core::fields::is_credential(
            name.as_str().as_bytes(),
        ));
        self.headers
            .try_insert(name, value)
            .map_err(|_| Error::new(ErrorKind::Limit))?;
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
            return Err(Error::new(ErrorKind::Invalid));
        }
        use base64::{Engine, engine::general_purpose::STANDARD};
        self.header(
            "authorization",
            format!("Basic {}", STANDARD.encode(format!("{user}:{password}"))),
        )
    }
    pub fn query(mut self, fields: &impl Serialize) -> Result<Self> {
        let q = serde_urlencoded::to_string(fields).map_err(|_| Error::new(ErrorKind::Invalid))?;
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
            serde_json::to_vec(value).map_err(|_| Error::new(ErrorKind::Json))?,
        ))
        .header("content-type", "application/json")
    }
    pub fn form(self, value: &impl Serialize) -> Result<Self> {
        self.body(Body::bytes(
            serde_urlencoded::to_string(value).map_err(|_| Error::new(ErrorKind::Invalid))?,
        ))
        .header("content-type", "application/x-www-form-urlencoded")
    }
    pub fn multipart(self, form: Multipart) -> Result<Self> {
        let (body, content_type) = form.finish()?;
        self.body(body).header("content-type", content_type)
    }
    pub fn range(self, start: u64, end: Option<u64>) -> Result<Self> {
        if end.is_some_and(|n| n < start) {
            return Err(Error::new(ErrorKind::Invalid));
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
