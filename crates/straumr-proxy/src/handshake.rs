//! The tunnel handshake without IO: CONNECT with its logins, and SOCKS 4, 4a
//! and 5. A driver moves bytes, owns the clock and makes the connections.
use crate::{
    Error, Result, Scheme,
    auth::{Exchange, LoginProvider, LoginScheme},
    digest::Session,
    proxy::{Proxy, Target, bare, ip},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fmt,
    io::{self, Read, Write},
    net::IpAddr,
    num::NonZeroUsize,
    sync::Arc,
};
use straumr_http::h1::{
    BodyFraming, ChunkStep, ChunkedDecoder, FieldSpan, Limits as HttpLimits, Method, Parsed,
    ResponseHead, Version, parse_response_head,
};
use url::Host;

/// What the driver has to do next.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// Write some of these bytes, then call `sent`.
    Send(&'a [u8]),
    /// Read at least one and at most this many bytes, then call `received`,
    /// or `eof` at the end of the stream. No valid reply ends in fewer bytes
    /// than this, so the first byte of the tunnel is never read here.
    Receive(usize),
    /// Open a fresh connection to the same proxy, then call `reconnected`.
    Reconnect,
    /// The connection is the tunnel.
    Open,
}

/// Bounds on what a proxy may send, apart from any time limit.
#[derive(Debug, Clone)]
pub struct Limits {
    response: HttpLimits,
    total: NonZeroUsize,
    legs: NonZeroUsize,
}

impl Limits {
    /// Configures the byte budget for one response head, the total bytes read
    /// across the handshake (including reconnections), and the request budget
    /// for a login (including the initial CONNECT).
    ///
    /// The head budget must be between 16 bytes and 16 MiB, inclusive.
    /// The total and request budgets must both be nonzero.
    pub fn new(head_bytes: usize, total_bytes: usize, login_requests: usize) -> Result<Self> {
        let total = NonZeroUsize::new(total_bytes)
            .ok_or(Error::Invalid(crate::InvalidInput::TotalLimit))?;
        let legs = NonZeroUsize::new(login_requests)
            .ok_or(Error::Invalid(crate::InvalidInput::LoginLimit))?;
        // The wire-byte cap already bounds how many fields fit in a head.
        // Keep the independent field-count ceiling.
        let response = HttpLimits::new()
            .try_with_max_start_line(head_bytes)
            .and_then(|limits| limits.try_with_max_header_bytes(head_bytes))
            .and_then(|limits| limits.try_with_max_field_line(head_bytes))
            .and_then(|limits| limits.try_with_max_headers(65_536))
            .map_err(|_| Error::Invalid(crate::InvalidInput::HeadLimit))?
            .with_max_body(total.get() as u64);
        Ok(Self {
            response,
            total,
            legs,
        })
    }

    /// Maximum bytes in one response head.
    pub fn head_bytes(&self) -> usize {
        self.response.max_start_line()
    }

    /// Maximum bytes read across the handshake.
    pub fn total_bytes(&self) -> usize {
        self.total.get()
    }

    /// Maximum requests for one login, including the initial CONNECT.
    pub fn login_requests(&self) -> usize {
        self.legs.get()
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new(16 << 10, 128 << 10, 6).expect("valid default proxy limits")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Head,
    Body(usize),
    Chunked,
    Method,
    Login,
    Socks5,
    Socks4,
    Reconnect,
    Open,
    Failed,
}

pub struct Handshake {
    entropy: Arc<dyn straumr_tls::tls::EntropySource>,
    proxy: Proxy,
    host: Host<String>,
    port: u16,
    limits: Limits,
    provider: Option<Arc<dyn LoginProvider>>,
    exchange: Option<(LoginScheme, Box<dyn Exchange>)>,
    out: Vec<u8>,
    sent: usize,
    /// The queued bytes hold a secret.
    secret: bool,
    state: State,
    buf: Vec<u8>,
    chunks: Option<ChunkedDecoder>,
    left: usize,
    legs: usize,
    /// The next request, queued once the body of a 407 has been read.
    next: Vec<u8>,
    disclosed: bool,
    accepted: bool,
    /// The Digest nonce the last request answered.
    digest: Option<Arc<Session>>,
    /// A new nonce replaced one that went stale, which happens once.
    renewed: bool,
}

impl Handshake {
    /// Supplies entropy for HTTP Digest client nonces.
    pub fn with_entropy(mut self, entropy: Arc<dyn straumr_tls::tls::EntropySource>) -> Self {
        self.entropy = entropy;
        self
    }

    /// A tunnel to `target` through `proxy`. For a scheme that resolves
    /// locally, the host of `target` has to be an address already.
    pub fn new(proxy: &Proxy, target: &Target) -> Result<Self> {
        Self::with(proxy, target, Limits::default(), None)
    }
    pub fn with(
        proxy: &Proxy,
        target: &Target,
        limits: Limits,
        provider: Option<Arc<dyn LoginProvider>>,
    ) -> Result<Self> {
        let mut this = Self {
            entropy: Arc::new(straumr_tls::rng::OsRng),
            proxy: proxy.clone(),
            host: target.host.clone(),
            port: target.port,
            left: limits.total_bytes(),
            limits,
            provider: provider.filter(|p| !proxy.scheme.is_socks() && p.wants(proxy)),
            exchange: None,
            out: Vec::new(),
            sent: 0,
            secret: false,
            state: State::Head,
            buf: Vec::new(),
            chunks: None,
            legs: 1,
            next: Vec::new(),
            disclosed: false,
            accepted: false,
            digest: None,
            renewed: false,
        };
        match proxy.scheme {
            Scheme::Http | Scheme::Https => {
                // With a login provider Basic waits until the proxy offers
                // nothing better, so the password is not sent for nothing.
                // A login Basic cannot carry waits for the challenge too.
                let basic = if this.provider.is_none() && !this.own_authorization() {
                    proxy.preemptive_basic()
                } else {
                    None
                };
                this.secret = basic.is_some() || this.own_authorization();
                this.out = this.request(basic.as_ref().map(http::HeaderValue::as_bytes));
            }
            Scheme::Socks4 | Scheme::Socks4a => {
                this.out = this.socks4()?;
                this.state = State::Socks4;
            }
            Scheme::Socks5 | Scheme::Socks5h => {
                if proxy.scheme == Scheme::Socks5 && ip(&this.host).is_none() {
                    return Err(Error::Invalid(crate::InvalidInput::UnresolvedSocks5Target));
                }
                this.out = match proxy.credentials {
                    Some(_) => vec![5, 2, 0, 2],
                    None => vec![5, 1, 0],
                };
                this.state = State::Method;
            }
        }
        Ok(this)
    }

    pub fn step(&self) -> Step<'_> {
        match self.state {
            State::Reconnect => return Step::Reconnect,
            State::Open => return Step::Open,
            _ => {}
        }
        if self.sent < self.out.len() {
            return Step::Send(&self.out[self.sent..]);
        }
        let n = self.buf.len();
        Step::Receive(
            match self.state {
                State::Head => {
                    4 - [&b"\r\n\r"[..], b"\r\n", b"\r"]
                        .iter()
                        .find(|s| self.buf.ends_with(s))
                        .map_or(0, |s| s.len())
                }
                State::Body(left) => left.min(HANDSHAKE_READ_SIZE),
                State::Chunked => self.chunks.as_ref().map_or(1, |chunks| {
                    // Outside payload, read bytewise to stop exactly at the end.
                    usize::try_from(
                        chunks
                            .remaining_chunk_data()
                            .clamp(1, HANDSHAKE_READ_SIZE as u64),
                    )
                    .unwrap_or(1)
                }),
                State::Method | State::Login => 2 - n,
                State::Socks4 => 8 - n,
                State::Socks5 => self.socks5_len() - n,
                _ => 1,
            }
            .min(self.left.max(1)),
        )
    }
    pub fn sent(&mut self, n: usize) {
        self.sent = (self.sent + n).min(self.out.len());
        self.disclosed |= self.secret && n > 0;
        if self.sent == self.out.len() {
            self.out.clear();
            self.sent = 0;
            self.secret = false;
        }
    }
    /// An error is final.
    pub fn received(&mut self, bytes: &[u8]) -> Result<()> {
        let result = self.accept(bytes);
        if result.is_err() {
            self.state = State::Failed;
        }
        result
    }
    /// The proxy closed the connection.
    pub fn eof(&mut self) -> Error {
        self.state = State::Failed;
        Error::Closed
    }
    pub fn reconnected(&mut self) {
        if self.state == State::Reconnect {
            self.state = State::Head;
        }
    }
    /// The bytes to send next hold a secret.
    pub fn holds_secret(&self) -> bool {
        self.secret
    }
    /// The login succeeded. An HTTP proxy may open a tunnel without having
    /// looked at the credentials, which this cannot tell apart.
    pub fn accepted(&self) -> bool {
        self.accepted
    }

    fn accept(&mut self, bytes: &[u8]) -> Result<()> {
        let max = match self.step() {
            Step::Receive(max) => max,
            _ => return Err(Error::Misuse(crate::Misuse::BytesBeforeRequest)),
        };
        if self.state == State::Failed || bytes.is_empty() || bytes.len() > max {
            return Err(Error::Misuse(crate::Misuse::OutOfOrder));
        }
        self.left -= bytes.len();
        match self.state {
            State::Body(left) => self.body(State::Body(left - bytes.len())),
            State::Head => {
                for &b in bytes {
                    if b == b'\n' && self.buf.last() != Some(&b'\r')
                        || b != b'\n' && self.buf.last() == Some(&b'\r')
                        || b == 0
                    {
                        return Err(Error::Protocol(crate::ProxyViolation::Http(
                            crate::HttpViolation::MalformedHead,
                        )));
                    }
                    self.buf.push(b);
                }
                if self.buf.ends_with(b"\r\n\r\n") {
                    let head = std::mem::take(&mut self.buf);
                    self.head(&head)?;
                } else if self.buf.len() >= self.limits.head_bytes() {
                    return Err(Error::Protocol(crate::ProxyViolation::Http(
                        crate::HttpViolation::HeadTooLong,
                    )));
                }
            }
            State::Chunked => {
                self.buf.extend_from_slice(bytes);
                let chunks = self
                    .chunks
                    .as_mut()
                    .ok_or(Error::Internal(crate::Invariant::MissingChunkDecoder))?;
                let consumed = match chunks.decode(&self.buf, false).map_err(|_| {
                    Error::Protocol(crate::ProxyViolation::Http(
                        crate::HttpViolation::MalformedChunked,
                    ))
                })? {
                    ChunkStep::NeedMore { consumed } | ChunkStep::Done { consumed } => consumed,
                    ChunkStep::Data { skip, len } => skip + len,
                    ChunkStep::Trailers { skip, len } => {
                        chunks.decode(b"", false).map_err(|_| {
                            Error::Protocol(crate::ProxyViolation::Http(
                                crate::HttpViolation::MalformedTrailers,
                            ))
                        })?;
                        skip + len
                    }
                    _ => return Err(Error::Internal(crate::Invariant::UnknownChunkEvent)),
                };
                self.buf.drain(..consumed);
                if chunks.is_done() {
                    self.chunks = None;
                    self.body(State::Body(0));
                }
            }
            _ => {
                self.buf.extend_from_slice(bytes);
                self.socks()?;
            }
        }
        if self.left == 0 && matches!(self.step(), Step::Receive(_)) {
            return Err(Error::Protocol(crate::ProxyViolation::ReplyTooLong));
        }
        Ok(())
    }

    fn own_authorization(&self) -> bool {
        self.proxy
            .headers
            .iter()
            .any(|(name, _)| *name == http::header::PROXY_AUTHORIZATION)
    }
    fn request(&self, authorization: Option<&[u8]>) -> Vec<u8> {
        let authority = self.authority();
        let mut out = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
        let mut field = |name: &[u8], value: &[u8]| {
            for part in [name, b": ", value, b"\r\n"] {
                out.extend_from_slice(part);
            }
        };
        if let Some(value) = authorization.filter(|_| !self.own_authorization()) {
            field(b"Proxy-Authorization", value);
        }
        for (name, value) in &self.proxy.headers {
            field(name.as_str().as_bytes(), value.as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    fn head(&mut self, head: &[u8]) -> Result<()> {
        let mut slots = vec![FieldSpan::default(); head.iter().filter(|&&b| b == b'\n').count()];
        let Parsed::Complete { head, .. } =
            parse_response_head(head, &self.limits.response, Method::Connect, &mut slots).map_err(
                |_| {
                    Error::Protocol(crate::ProxyViolation::Http(
                        crate::HttpViolation::MalformedResponse,
                    ))
                },
            )?
        else {
            return Err(Error::Protocol(crate::ProxyViolation::Http(
                crate::HttpViolation::IncompleteResponse,
            )));
        };
        let response = head.view();
        let fields = Fields(response);
        let status = response.status();
        match status {
            101 => Err(Error::Protocol(crate::ProxyViolation::Http(
                crate::HttpViolation::UnaskedUpgrade,
            ))),
            // Interim. The total bounds how many there can be.
            100..=199 => Ok(()),
            200..=299 => {
                if let Some((scheme, mut exchange)) = self.exchange.take()
                    && let Some(Some(token)) = challenge(&fields, scheme)
                {
                    exchange.step(Some(&token?))?;
                }
                if let Some(session) = &self.digest {
                    session.prove();
                }
                self.accepted = true;
                self.state = State::Open;
                Ok(())
            }
            407 => self.challenged(&fields),
            status => Err(Error::Refused { status }),
        }
    }

    fn challenged(&mut self, fields: &Fields<'_>) -> Result<()> {
        if self.legs >= self.limits.login_requests() {
            return Err(Error::Protocol(crate::ProxyViolation::Http(
                crate::HttpViolation::TooManyLoginRequests,
            )));
        }
        self.legs += 1;
        let first = self.exchange.is_none();
        let authorization = if let Some((scheme, exchange)) = &mut self.exchange {
            // A repeated bare challenge means the last token was refused.
            let Some(Some(token)) = challenge(fields, *scheme) else {
                return Err(Error::AuthenticationRejected);
            };
            let token = exchange
                .step(Some(&token?))?
                .ok_or(Error::AuthenticationRejected)?;
            scheme.header(&token)
        } else if let Some(start) = (!self.disclosed).then(|| self.start(fields)).transpose()?
            && let Some((scheme, mut exchange)) = start
        {
            let token = exchange.step(None)?.ok_or(Error::AuthenticationRequired)?;
            self.exchange = Some((scheme, exchange));
            scheme.header(&token)
        } else if let Some(digest) = self.digest(fields)? {
            digest
        } else if self.disclosed {
            return Err(Error::AuthenticationRejected);
        } else if fields
            .all("proxy-authenticate")
            .any(crate::digest::offers_basic)
            && let Some(basic) = self.proxy.basic_authorization()?
        {
            basic.as_bytes().to_vec()
        } else {
            return Err(Error::AuthenticationRequired);
        };
        self.next = self.request(Some(&authorization));
        let framing = fields.framing();
        if framing == Some(State::Chunked) {
            // Use the shared HTTP/1 grammar and its chunk-line limit.
            self.chunks = Some(ChunkedDecoder::new(
                &HttpLimits::new().with_max_body(self.left as u64),
            ));
        }
        match framing {
            Some(next) => self.body(next),
            // A connection-bound login cannot move to another connection.
            None if !first => {
                return Err(Error::Protocol(crate::ProxyViolation::Http(
                    crate::HttpViolation::ClosedDuringLogin,
                )));
            }
            None => {
                self.body(State::Body(0));
                self.state = State::Reconnect;
            }
        }
        Ok(())
    }
    fn start(&self, fields: &Fields<'_>) -> Result<Option<(LoginScheme, Box<dyn Exchange>)>> {
        let Some(provider) = &self.provider else {
            return Ok(None);
        };
        for &scheme in provider.schemes() {
            if fields.offers(scheme.name()).is_some() {
                return Ok(Some((scheme, provider.start(scheme, &self.proxy)?)));
            }
        }
        Ok(None)
    }
    /// A Digest answer to this 407, or None to go on to Basic.
    fn digest(&mut self, fields: &Fields<'_>) -> Result<Option<Vec<u8>>> {
        if self.proxy.credentials.is_none() || self.own_authorization() {
            return Ok(None);
        }
        let Some((session, stale)) = Session::pick(fields.all("proxy-authenticate")) else {
            return Ok(None);
        };
        if crate::auth::password_refused(
            self.disclosed,
            self.digest.as_deref(),
            Some(stale),
            fields
                .all("proxy-authenticate")
                .any(crate::digest::offers_basic),
        ) || self.renewed
        {
            return Err(Error::AuthenticationRejected);
        }
        self.renewed = self.digest.is_some();
        let login = self
            .proxy
            .credentials
            .as_ref()
            .ok_or(Error::AuthenticationRequired)?;
        let value =
            session.authorization(login, "CONNECT", &self.authority(), self.entropy.as_ref())?;
        self.digest = Some(Arc::new(session));
        Ok(Some(value.as_bytes().to_vec()))
    }
    /// Answer the first request with a nonce from an earlier login.
    pub(crate) fn resume(&mut self, session: Arc<Session>) -> Result<()> {
        let Some(login) = &self.proxy.credentials else {
            return Ok(());
        };
        if self.proxy.scheme.is_socks()
            || self.own_authorization()
            || self.provider.is_some()
            || self.sent > 0
            || self.state != State::Head
        {
            return Ok(());
        }
        let value =
            session.authorization(login, "CONNECT", &self.authority(), self.entropy.as_ref())?;
        self.out = self.request(Some(value.as_bytes()));
        self.secret = true;
        self.digest = Some(session);
        Ok(())
    }
    /// The Digest nonce in use, to keep for later logins.
    pub(crate) fn session(&self) -> Option<Arc<Session>> {
        self.digest.clone()
    }
    fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
    /// Move through the body of a 407. At its end the next request goes out.
    fn body(&mut self, state: State) {
        self.state = match state {
            State::Body(0) => {
                self.out = std::mem::take(&mut self.next);
                self.sent = 0;
                self.secret = true;
                State::Head
            }
            state => state,
        };
    }
    fn socks4(&self) -> Result<Vec<u8>> {
        let mut out = vec![4, 1];
        out.extend_from_slice(&self.port.to_be_bytes());
        let name = match (ip(&self.host), &self.host) {
            (Some(IpAddr::V4(v4)), _) => {
                out.extend_from_slice(&v4.octets());
                None
            }
            (None, Host::Domain(name)) if self.proxy.scheme == Scheme::Socks4a => {
                // 0.0.0.x with x set announces a name after the user.
                out.extend_from_slice(&[0, 0, 0, 1]);
                Some(name)
            }
            (None, _) => return Err(Error::Invalid(crate::InvalidInput::UnresolvedSocks4Target)),
            _ => {
                return Err(Error::Unsupported(
                    crate::UnsupportedFeature::Ipv6ThroughSocks4,
                ));
            }
        };
        // Proxy::with_credentials refused a NUL in the user and a password.
        if let Some(c) = &self.proxy.credentials {
            out.extend_from_slice(&c.user);
        }
        out.push(0);
        if let Some(name) = name {
            out.extend_from_slice(name.as_bytes());
            out.push(0);
        }
        Ok(out)
    }
    fn socks5_request(&mut self) {
        let mut out = vec![5, 1, 0];
        match (ip(&self.host), &self.host) {
            (Some(IpAddr::V4(v4)), _) => {
                out.push(1);
                out.extend_from_slice(&v4.octets());
            }
            (Some(IpAddr::V6(v6)), _) => {
                out.push(4);
                out.extend_from_slice(&v6.octets());
            }
            (None, host) => {
                // A Target holds at most 255 bytes of name.
                let name = bare(host);
                out.extend_from_slice(&[
                    3,
                    u8::try_from(name.len()).expect("SOCKS target names are at most 255 bytes"),
                ]);
                out.extend_from_slice(name.as_bytes());
            }
        }
        out.extend_from_slice(&self.port.to_be_bytes());
        self.out = out;
        self.state = State::Socks5;
    }
    fn socks5_len(&self) -> usize {
        match *self.buf.as_slice() {
            [_, _, _, 1, ..] => 10,
            [_, _, _, 4, ..] => 22,
            [_, _, _, 3] => 5,
            [_, _, _, 3, n, ..] => 7 + usize::from(n),
            _ => 4,
        }
    }
    fn socks(&mut self) -> Result<()> {
        let version = match self.state {
            State::Method | State::Socks5 => 5,
            State::Socks4 => 0,
            // Servers disagree about the version of the login reply.
            _ => self.buf[0],
        };
        if self.buf[0] != version {
            return Err(Error::Protocol(crate::ProxyViolation::Socks(
                crate::SocksViolation::NotAReply,
            )));
        }
        let Some(&code) = self.buf.get(1) else {
            return Ok(());
        };
        match self.state {
            State::Method => match (code, &self.proxy.credentials) {
                (0, _) => self.socks5_request(),
                (2, Some(c)) => {
                    // Proxy::with_credentials bounds both to 255 bytes.
                    let len = |field: &[u8]| {
                        u8::try_from(field.len())
                            .expect("SOCKS 5 login fields are at most 255 bytes")
                    };
                    self.out = [
                        &[1, len(&c.user)],
                        c.user.as_slice(),
                        &[len(&c.password)],
                        &c.password,
                    ]
                    .concat();
                    self.secret = true;
                    self.state = State::Login;
                }
                (0xff, _) => return Err(Error::AuthenticationRequired),
                _ => {
                    return Err(Error::Protocol(crate::ProxyViolation::Socks(
                        crate::SocksViolation::UnofferedLogin,
                    )));
                }
            },
            State::Login => {
                if code != 0 {
                    return Err(Error::AuthenticationRejected);
                }
                self.accepted = true;
                self.socks5_request();
            }
            State::Socks5 => {
                if code != 0 {
                    return Err(Error::Socks(code));
                }
                if self.buf.len() >= 4 && !matches!(self.buf[3], 1 | 3 | 4) {
                    return Err(Error::Protocol(crate::ProxyViolation::Socks(
                        crate::SocksViolation::AddressType,
                    )));
                }
                if self.buf.len() < 5 || self.buf.len() < self.socks5_len() {
                    return Ok(());
                }
                self.state = State::Open;
            }
            _ => {
                if code != 90 {
                    return Err(Error::Socks(code));
                }
                if self.buf.len() < 8 {
                    return Ok(());
                }
                self.state = State::Open;
            }
        }
        self.buf.clear();
        Ok(())
    }
}
impl fmt::Debug for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshake")
            .field("proxy", &self.proxy)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The outer option is whether the scheme is offered, the inner one whether
/// it came with a token.
fn challenge(fields: &Fields<'_>, scheme: LoginScheme) -> Option<Option<Result<Vec<u8>>>> {
    let rest = fields.offers(scheme.name())?;
    Some((!rest.is_empty()).then(|| {
        STANDARD.decode(rest).map_err(|_| {
            Error::Protocol(crate::ProxyViolation::Http(
                crate::HttpViolation::LoginToken,
            ))
        })
    }))
}

/// The header fields of a head that ends in an empty line.
struct Fields<'a>(ResponseHead<'a>);
impl<'a> Fields<'a> {
    fn all(&self, name: &str) -> impl Iterator<Item = &'a [u8]> {
        self.0
            .headers()
            .filter_map(move |(field, value)| field.eq_ignore_ascii_case(name).then_some(value))
    }
    /// What follows the name of an offered login scheme.
    fn offers(&self, scheme: &str) -> Option<&'a [u8]> {
        self.all("proxy-authenticate").find_map(|value| {
            let mut quoted = false;
            let mut escaped = false;
            value
                .split(move |b| {
                    if escaped {
                        escaped = false;
                    } else {
                        match b {
                            b'\\' if quoted => escaped = true,
                            b'"' => quoted = !quoted,
                            b',' => return !quoted,
                            _ => {}
                        }
                    }
                    false
                })
                .find_map(|part| {
                    let part = part.trim_ascii();
                    let end = part.iter().position(|b| *b == b' ').unwrap_or(part.len());
                    part[..end]
                        .eq_ignore_ascii_case(scheme.as_bytes())
                        .then(|| part[end..].trim_ascii())
                })
        })
    }
    /// How to read past a 407 while honoring the legacy Proxy-Connection field.
    fn framing(&self) -> Option<State> {
        let has = |name, token: &[u8]| {
            self.all(name).any(|v| {
                v.split(|b| *b == b',')
                    .any(|t| straumr_http::h1::grammar::trim_ows(t).eq_ignore_ascii_case(token))
            })
        };
        let kept = has("connection", b"keep-alive") || has("proxy-connection", b"keep-alive");
        if has("connection", b"close")
            || has("proxy-connection", b"close")
            || self.0.version() == Version::Http10 && !kept
        {
            return None;
        }
        match self.0.framing() {
            BodyFraming::Chunked => Some(State::Chunked),
            BodyFraming::Length(n) => usize::try_from(n).ok().map(State::Body),
            BodyFraming::None => Some(State::Body(0)),
            _ => None,
        }
    }
}

/// Where a driver stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Open,
    Reconnect,
}

const HANDSHAKE_READ_SIZE: usize = 4096;

pub(crate) fn handshake_io_error(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Error::Timeout,
        _ => Error::Io(error),
    }
}

pub(crate) fn poll_drive(
    handshake: &mut Handshake,
    flushed: &mut bool,
    mut write: impl FnMut(&[u8], bool) -> std::task::Poll<Result<usize>>,
    mut flush: impl FnMut() -> std::task::Poll<io::Result<()>>,
    mut read: impl FnMut(&mut [u8]) -> std::task::Poll<io::Result<usize>>,
    mut received: impl FnMut(bool),
) -> std::task::Poll<Result<Progress>> {
    use std::task::{Poll, ready};
    let mut buf = [0; HANDSHAKE_READ_SIZE];
    loop {
        match handshake.step() {
            Step::Open => return Poll::Ready(Ok(Progress::Open)),
            Step::Reconnect => return Poll::Ready(Ok(Progress::Reconnect)),
            Step::Send(bytes) => match ready!(write(bytes, handshake.holds_secret())) {
                Ok(0) => return Poll::Ready(Err(handshake.eof())),
                Ok(n) => {
                    handshake.sent(n);
                    *flushed = false;
                }
                Err(Error::Io(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(Err(e)),
            },
            Step::Receive(max) => {
                if !*flushed {
                    ready!(flush()).map_err(handshake_io_error)?;
                    *flushed = true;
                }
                let max = max.min(buf.len());
                match ready!(read(&mut buf[..max])) {
                    Ok(0) => return Poll::Ready(Err(handshake.eof())),
                    Ok(n) => {
                        let result = handshake.received(&buf[..n]);
                        // Only a whole reply says anything about the password:
                        // a broken reply, a misdriven handshake or a bug does not.
                        received(match &result {
                            Ok(()) => !matches!(handshake.step(), Step::Receive(_)),
                            Err(e) => !matches!(
                                e,
                                Error::Protocol(_) | Error::Misuse(_) | Error::Internal(_)
                            ),
                        });
                        result?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(handshake_io_error(e))),
                }
            }
        }
    }
}

/// Run a handshake over a stream the caller owns. On `Open` the stream is the
/// tunnel and nothing of it has been read. Time limits are the stream's.
pub fn drive(io: &mut (impl Read + Write), handshake: &mut Handshake) -> Result<Progress> {
    use std::{cell::RefCell, task::Poll};
    let io = RefCell::new(io);
    let mut flushed = true;
    match poll_drive(
        handshake,
        &mut flushed,
        |bytes, _| Poll::Ready(io.borrow_mut().write(bytes).map_err(handshake_io_error)),
        || Poll::Ready(io.borrow_mut().flush()),
        |buf| Poll::Ready(io.borrow_mut().read(buf)),
        |_| {},
    ) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("blocking IO always returns Ready"),
    }
}
