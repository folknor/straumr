#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod h1;
pub mod h2;

mod body;
mod client;
mod decode;
pub mod resume;
mod session;
mod transport;
pub use body::{Body, Multipart};
pub use bytes::Bytes;
pub use client::{BlockingClient, BlockingResponse, Client, Config, Redirect, Response};
pub use http::{self, HeaderMap, Method, StatusCode};
pub use transport::{Connect, Connector, Driver, Duplex, Protocol, Target, Tcp, Transport};
pub use url::Url;

use http::header::*;
use serde::Serialize;
use std::{
    io,
    time::{Duration, Instant, SystemTime},
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Connect,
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
    Decode,
    Resume,
    Json,
    Reset(u32),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        e.get_ref()
            .and_then(|e| e.downcast_ref::<Self>())
            .copied()
            .unwrap_or(Self::Transport)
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
    pub expect_continue: bool,
    pub redirects: Option<Redirect>,
    pub limit: Option<u64>,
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
            expect_continue: false,
            redirects: None,
            limit: None,
        })
    }
    pub fn get(url: &str) -> Result<Self> {
        Self::new(Method::GET, url)
    }
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self> {
        self.headers.insert(
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::Invalid)?,
            HeaderValue::from_bytes(value.as_ref()).map_err(|_| Error::Invalid)?,
        );
        Ok(self)
    }
    pub fn bearer(self, token: &str) -> Result<Self> {
        self.header("authorization", format!("Bearer {token}"))
    }
    pub fn basic(self, user: &str, password: &str) -> Result<Self> {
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
        httpdate::parse_http_date(s)
            .ok()?
            .duration_since(now)
            .unwrap_or_default(),
    )
}

fn after(now: Instant, duration: Duration) -> Instant {
    now.checked_add(duration)
        .unwrap_or_else(|| now + Duration::from_secs(315360000))
}
