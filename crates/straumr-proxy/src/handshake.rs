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
    sync::Arc,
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
#[non_exhaustive]
pub struct Limits {
    /// One response head.
    pub head: usize,
    /// Everything read over the whole handshake, interim responses, bodies
    /// and reconnections included.
    pub total: usize,
    /// Requests sent to finish one login.
    pub legs: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            head: 16 << 10,
            total: 128 << 10,
            legs: 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Head,
    Body(usize),
    ChunkSize,
    ChunkData(usize),
    ChunkEnd,
    Trailer,
    Method,
    Login,
    Socks5,
    Socks4,
    Reconnect,
    Open,
    Failed,
}

pub struct Handshake {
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
    left: usize,
    legs: usize,
    /// The next request, queued once the body of a 407 has been read.
    next: Vec<u8>,
    disclosed: bool,
    accepted: bool,
    answered: bool,
    /// The Digest nonce the last request answered.
    digest: Option<Arc<Session>>,
    /// A new nonce replaced one that went stale, which happens once.
    renewed: bool,
}

impl Handshake {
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
            proxy: proxy.clone(),
            host: target.host.clone(),
            port: target.port,
            left: limits.total,
            limits,
            provider: provider.filter(|p| !proxy.scheme.is_socks() && p.wants(proxy)),
            exchange: None,
            out: Vec::new(),
            sent: 0,
            secret: false,
            state: State::Head,
            buf: Vec::new(),
            legs: 1,
            next: Vec::new(),
            disclosed: false,
            accepted: false,
            answered: false,
            digest: None,
            renewed: false,
        };
        match proxy.scheme {
            Scheme::Http | Scheme::Https => {
                // With a login provider Basic waits until the proxy offers
                // nothing better, so the password is not sent for nothing.
                let basic = if this.provider.is_none() {
                    proxy.basic_authorization()?
                } else {
                    None
                };
                this.secret = basic.is_some() || this.own_authorization();
                this.out = this.request(basic.as_ref().map(|v| v.as_bytes()));
            }
            Scheme::Socks4 | Scheme::Socks4a => {
                this.out = this.socks4()?;
                this.state = State::Socks4;
            }
            Scheme::Socks5 | Scheme::Socks5h => {
                if proxy.scheme == Scheme::Socks5 && ip(&this.host).is_none() {
                    return Err(Error::Invalid("unresolved target for a socks5 proxy"));
                }
                if let Some(c) = &proxy.credentials
                    && (!(1..=255).contains(&c.user.len()) || c.password.len() > 255)
                {
                    return Err(Error::Invalid("SOCKS credentials"));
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
                State::Body(left) | State::ChunkData(left) => left.min(4096),
                State::ChunkSize | State::ChunkEnd | State::Trailer => {
                    2 - usize::from(self.buf.ends_with(b"\r"))
                }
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
    /// The proxy sent at least one byte.
    pub fn answered(&self) -> bool {
        self.answered
    }

    fn accept(&mut self, bytes: &[u8]) -> Result<()> {
        let max = match self.step() {
            Step::Receive(max) => max,
            _ => return Err(Error::Protocol("bytes before a request")),
        };
        if self.state == State::Failed || bytes.is_empty() || bytes.len() > max {
            return Err(Error::Protocol("handshake driven out of order"));
        }
        self.answered = true;
        self.left -= bytes.len();
        match self.state {
            State::Body(left) => self.body(State::Body(left - bytes.len())),
            State::ChunkData(left) => self.body(State::ChunkData(left - bytes.len())),
            State::Head => {
                for &b in bytes {
                    if b == b'\n' && self.buf.last() != Some(&b'\r')
                        || b != b'\n' && self.buf.last() == Some(&b'\r')
                        || b == 0
                    {
                        return Err(Error::Protocol("malformed response head"));
                    }
                    self.buf.push(b);
                }
                if self.buf.ends_with(b"\r\n\r\n") {
                    let head = std::mem::take(&mut self.buf);
                    self.head(&head)?;
                } else if self.buf.len() >= self.limits.head {
                    return Err(Error::Protocol("response head too long"));
                }
            }
            State::ChunkSize | State::ChunkEnd | State::Trailer => {
                self.buf.extend_from_slice(bytes);
                if self.buf.ends_with(b"\r\n") {
                    let line = std::mem::take(&mut self.buf);
                    self.line(&line[..line.len() - 2])?;
                } else if self.buf.len() > 1024 {
                    return Err(Error::Protocol("chunk line too long"));
                }
            }
            _ => {
                self.buf.extend_from_slice(bytes);
                self.socks()?;
            }
        }
        if self.left == 0 && matches!(self.step(), Step::Receive(_)) {
            return Err(Error::Protocol("reply too long"));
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
        let (minor, status) = match head {
            [
                b'H',
                b'T',
                b'T',
                b'P',
                b'/',
                b'1',
                b'.',
                minor @ (b'0' | b'1'),
                b' ',
                a @ b'1'..=b'9',
                b @ b'0'..=b'9',
                c @ b'0'..=b'9',
                b' ' | b'\r',
                ..,
            ] => {
                let digit = |d: &u8| u16::from(d - b'0');
                (*minor, digit(a) * 100 + digit(b) * 10 + digit(c))
            }
            _ => return Err(Error::Protocol("not an HTTP response")),
        };
        // No line may disappear from the framing decision because its name
        // was malformed. Keep CONNECT's optional reason and exact read boundary.
        for line in head.split(|b| *b == b'\n').skip(1) {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                break;
            }
            let valid = line.iter().position(|b| *b == b':').is_some_and(|i| {
                http::HeaderName::from_bytes(&line[..i]).is_ok()
                    && http::HeaderValue::from_bytes(&line[i + 1..]).is_ok()
            });
            if !valid {
                return Err(Error::Protocol("malformed proxy header"));
            }
        }
        let fields = Fields(head);
        match status {
            101 => Err(Error::Protocol("upgrade that was not asked for")),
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
            407 => self.challenged(&fields, minor),
            status => Err(Error::Refused { status }),
        }
    }

    fn challenged(&mut self, fields: &Fields<'_>, minor: u8) -> Result<()> {
        if self.legs >= self.limits.legs {
            return Err(Error::Protocol("login took too many requests"));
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
        } else if let Some(basic) = self.proxy.basic_authorization()?
            && fields.offers("basic").is_some()
        {
            basic.as_bytes().to_vec()
        } else {
            return Err(Error::AuthenticationRequired);
        };
        self.next = self.request(Some(&authorization));
        match fields.framing(minor)? {
            Some(next) => self.body(next),
            // A connection-bound login cannot move to another connection.
            None if !first => return Err(Error::Protocol("connection closed during the login")),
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
        match &self.digest {
            // A nonce that never let anything through refused the password.
            Some(last) if !stale && !last.proven() => return Err(Error::AuthenticationRejected),
            Some(_) if self.renewed => return Err(Error::AuthenticationRejected),
            Some(_) => self.renewed = true,
            // Basic went first, to a proxy that takes Basic.
            None if self.disclosed && fields.offers("basic").is_some() => {
                return Err(Error::AuthenticationRejected);
            }
            None => {}
        }
        let login = self
            .proxy
            .credentials
            .as_ref()
            .ok_or(Error::AuthenticationRequired)?;
        let value = session.authorization(login, "CONNECT", &self.authority())?;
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
        let value = session.authorization(login, "CONNECT", &self.authority())?;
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
            State::ChunkData(0) => State::ChunkEnd,
            state => state,
        };
    }
    fn line(&mut self, line: &[u8]) -> Result<()> {
        match self.state {
            State::ChunkSize => {
                let end = line
                    .iter()
                    .position(|b| matches!(b, b';' | b' ' | b'\t'))
                    .unwrap_or(line.len());
                let digits = std::str::from_utf8(&line[..end])
                    .ok()
                    .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()));
                let size = digits
                    .and_then(|s| usize::from_str_radix(s, 16).ok())
                    .ok_or(Error::Protocol("chunk size"))?;
                if size > self.left {
                    return Err(Error::Protocol("reply too long"));
                }
                self.state = match size {
                    0 => State::Trailer,
                    n => State::ChunkData(n),
                };
            }
            State::ChunkEnd if line.is_empty() => self.state = State::ChunkSize,
            State::ChunkEnd => return Err(Error::Protocol("chunk end")),
            _ if line.is_empty() => self.body(State::Body(0)),
            _ => {}
        }
        Ok(())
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
            (None, _) => return Err(Error::Invalid("unresolved target for a socks4 proxy")),
            _ => return Err(Error::Unsupported("an IPv6 target through SOCKS 4")),
        };
        if let Some(c) = &self.proxy.credentials {
            if c.user.contains(&0) {
                return Err(Error::Invalid("SOCKS credentials"));
            }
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
                out.extend_from_slice(&[3, name.len() as u8]);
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
            return Err(Error::Protocol("not a SOCKS reply"));
        }
        let Some(&code) = self.buf.get(1) else {
            return Ok(());
        };
        match self.state {
            State::Method => match (code, &self.proxy.credentials) {
                (0, _) => self.socks5_request(),
                (2, Some(c)) => {
                    self.out = [
                        &[1, c.user.len() as u8],
                        c.user.as_slice(),
                        &[c.password.len() as u8],
                        &c.password,
                    ]
                    .concat();
                    self.secret = true;
                    self.state = State::Login;
                }
                (0xff, _) => return Err(Error::AuthenticationRequired),
                _ => return Err(Error::Protocol("a SOCKS login that was not offered")),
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
                    return Err(Error::Protocol("SOCKS address type"));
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
        STANDARD
            .decode(rest)
            .map_err(|_| Error::Protocol("login token"))
    }))
}

/// The header fields of a head that ends in an empty line.
struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn all(&self, name: &str) -> impl Iterator<Item = &'a [u8]> {
        self.0
            .split(|b| *b == b'\n')
            .skip(1)
            .filter_map(move |line| {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let colon = line.iter().position(|b| *b == b':')?;
                line[..colon]
                    .eq_ignore_ascii_case(name.as_bytes())
                    .then(|| line[colon + 1..].trim_ascii())
            })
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
    /// How to read past the body of a 407, or None when the connection
    /// cannot be used again. Ambiguous framing is an error: guessing would
    /// read the next reply from the wrong place.
    fn framing(&self, minor: u8) -> Result<Option<State>> {
        let has = |name, token: &str| {
            self.all(name).any(|v| {
                v.split(|b| *b == b',')
                    .any(|t| t.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
            })
        };
        let mut length = None;
        for value in self.all("content-length") {
            let n = std::str::from_utf8(value)
                .ok()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or(Error::Protocol("response length"))?;
            if length.is_some() {
                return Err(Error::Protocol("response length"));
            }
            length = Some(n);
        }
        let mut codings = self.all("transfer-encoding");
        let coding = codings.next();
        if coding.is_some_and(|c| !c.eq_ignore_ascii_case(b"chunked"))
            || codings.next().is_some()
            || coding.is_some() && (length.is_some() || minor == b'0')
        {
            return Err(Error::Protocol("response framing"));
        }
        let kept = has("connection", "keep-alive") || has("proxy-connection", "keep-alive");
        if has("connection", "close") || has("proxy-connection", "close") || minor == b'0' && !kept
        {
            return Ok(None);
        }
        Ok(match (coding, length) {
            (Some(_), _) => Some(State::ChunkSize),
            (None, Some(n)) => Some(State::Body(n)),
            (None, None) => None,
        })
    }
}

/// Where a driver stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Open,
    Reconnect,
}

/// Run a handshake over a stream the caller owns. On `Open` the stream is the
/// tunnel and nothing of it has been read. Time limits are the stream's.
pub fn drive(io: &mut (impl Read + Write), handshake: &mut Handshake) -> Result<Progress> {
    let retry = |e: &io::Error| e.kind() == io::ErrorKind::Interrupted;
    let failed = |e: io::Error| match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Error::Timeout,
        _ => Error::Io(e),
    };
    let mut buf = [0; 4096];
    let mut flushed = true;
    loop {
        match handshake.step() {
            Step::Open => return Ok(Progress::Open),
            Step::Reconnect => return Ok(Progress::Reconnect),
            Step::Send(bytes) => match io.write(bytes) {
                Ok(0) => return Err(handshake.eof()),
                Ok(n) => {
                    handshake.sent(n);
                    flushed = false;
                }
                Err(e) if retry(&e) => {}
                Err(e) => return Err(failed(e)),
            },
            Step::Receive(max) => {
                if !std::mem::replace(&mut flushed, true) {
                    io.flush().map_err(failed)?;
                }
                let max = max.min(buf.len());
                match io.read(&mut buf[..max]) {
                    Ok(0) => return Err(handshake.eof()),
                    Ok(n) => handshake.received(&buf[..n])?,
                    Err(e) if retry(&e) => {}
                    Err(e) => return Err(failed(e)),
                }
            }
        }
    }
}
