//! Opening connections from a URL (feature `dial`). Sockets, TLS and proxies
//! are those of `straumr-http`; this adds the deadline and the upgrade.

use std::{
    fmt,
    future::{Future, poll_fn},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use futures_lite::{AsyncRead, AsyncWrite, future};
use straumr_http::{
    Clock, Connector, Driver, Duplex, Error as HttpError, Protocol, Target, TlsPolicy, Url, socket,
    tls,
};

use crate::{
    conn::Connection,
    error::HandshakeError,
    handshake::ClientHandshake,
    head::{self, MAX_HEAD},
    url::WsUrl,
};

/// One read while the response head is incomplete.
const HEAD_CHUNK: usize = 4096;

#[derive(Clone)]
enum Route {
    Direct(TlsPolicy),
    Connector(Arc<dyn Connector>),
}

type Entropy = dyn Fn(&mut [u8]) -> Result<(), HandshakeError> + Send + Sync;

/// How connections are opened: the route, the TLS trust, and the deadline.
/// Keep one for many connections; clones share the loaded trust roots.
///
/// Pass it to [`blocking::dial`](crate::blocking::dial) or, with the `tokio`
/// feature, `tokio::dial`. By default a connection goes straight to the
/// server and trusts the root sets compiled in (features `webpki-roots` and
/// `native-roots`; with neither, every `wss` server is refused until
/// [`with_tls`](Self::with_tls) says whom to trust).
///
/// # Examples
///
/// ```no_run
/// use std::time::Duration;
/// use straumr_ws::{ClientHandshake, Dialer, blocking};
///
/// let dialer = Dialer::new().with_timeout(Duration::from_secs(10));
/// let request = ClientHandshake::new()
///     .with_protocols(&["jmap"])
///     .with_header("authorization", b"Bearer t0k3n");
/// let (mut ws, protocol) = blocking::dial("wss://mail.example/ws", &request, &dialer)?;
/// assert_eq!(protocol.as_deref(), Some("jmap"));
/// ws.send_text("{}")?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct Dialer {
    route: Route,
    clock: Option<Arc<dyn Clock>>,
    entropy: Option<Arc<Entropy>>,
    timeout: Duration,
    keepalive: Option<Duration>,
    address: Option<SocketAddr>,
}

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialer")
            .field("timeout", &self.timeout)
            .field("tcp_keepalive", &self.keepalive)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Default for Dialer {
    fn default() -> Self {
        Self::new()
    }
}

impl Dialer {
    /// Default budget for the full WebSocket opening handshake.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

    /// A direct route, 30 seconds to be ready, TCP keepalive after 60.
    ///
    /// # Examples
    ///
    /// See [`Dialer`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            route: Route::Direct(TlsPolicy::default()),
            clock: None,
            entropy: None,
            timeout: Self::DEFAULT_TIMEOUT,
            keepalive: Some(straumr_http::socket::DEFAULT_TCP_KEEPALIVE),
            address: None,
        }
    }

    /// Supplies timestamps and deadline wakeups for opening a connection.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Supplies cryptographically secure bytes for the opening nonce and
    /// the connection's masking keys.
    pub fn with_entropy(
        mut self,
        fill: impl Fn(&mut [u8]) -> Result<(), HandshakeError> + Send + Sync + 'static,
    ) -> Self {
        self.entropy = Some(Arc::new(fill));
        self
    }

    /// The time for everything from the name lookup to the verified `101`,
    /// proxies and TLS included. A connector may have a shorter limit of its
    /// own: `ProxyConnector` does.
    ///
    /// # Examples
    ///
    /// See [`Dialer`].
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Goes straight to the server and authenticates it by `policy`: other
    /// roots, another verifier, a client identity. Replaces a connector.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Dialer, straumr_http::{TlsPolicy, straumr_tls::tls::RootCertStore}};
    ///
    /// let private_ca = RootCertStore::new();
    /// let dialer = Dialer::new().with_tls(TlsPolicy::with_roots(private_ca));
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_tls(mut self, policy: TlsPolicy) -> Self {
        self.route = Route::Direct(policy);
        self
    }

    /// Opens streams through `connector`, such as the `HttpConnector` of
    /// `straumr-proxy`, which finds the proxy and tunnels through it. TLS is
    /// the connector's then, and so is the trust. Replaces
    /// [`with_tls`](Self::with_tls).
    ///
    /// The connector is asked for an `http` or `https` URL in place of `ws`
    /// or `wss`, and for a tunnel ([`Target::tunnel`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use straumr_ws::{Dialer, straumr_http::Direct};
    ///
    /// let dialer = Dialer::new().with_connector(Arc::new(Direct::default()));
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_connector(mut self, connector: Arc<dyn Connector>) -> Self {
        self.route = Route::Connector(connector);
        self
    }

    /// Idle time before TCP probes the peer. Not the WebSocket
    /// [`Keepalive`](crate::Keepalive), which the handshake carries.
    ///
    /// # Examples
    ///
    /// ```
    /// let dialer = straumr_ws::Dialer::new().with_tcp_keepalive(None);
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_tcp_keepalive(mut self, idle: Option<Duration>) -> Self {
        self.keepalive = idle;
        self
    }

    /// Connects to `address` without looking the host up. The certificate and
    /// the `Host` are still those of the URL.
    ///
    /// # Examples
    ///
    /// ```
    /// let dialer = straumr_ws::Dialer::new().with_address(([127, 0, 0, 1], 9222).into());
    /// # let _ = dialer;
    /// ```
    #[must_use]
    pub fn with_address(mut self, address: SocketAddr) -> Self {
        self.address = Some(address);
        self
    }

    /// A stream that is ready for the upgrade request.
    async fn connect(
        &self,
        url: &WsUrl,
        driver: Driver,
        end: Instant,
    ) -> Result<Box<dyn Duplex>, DialError> {
        let target = Target {
            url: http_url(url).ok_or(DialError::Invalid(HandshakeError::ParserDisagreement))?,
            address: self.address,
            protocol: Protocol::Http1,
            keepalive: self.keepalive,
            driver,
            deadline: end,
            tunnel: true,
        };
        let transport = match &self.route {
            Route::Connector(connector) => {
                until(
                    self.clock.as_deref(),
                    driver,
                    end,
                    Stage::Connector,
                    async {
                        connector.connect(target).await.map_err(|e| match e {
                            HttpError::ConnectTimeout => DialError::Timeout(Stage::Connector),
                            e => DialError::Connector(e),
                        })
                    },
                )
                .await?
            }
            Route::Direct(policy) => {
                let list = match self.address {
                    // budget: fixed: one address
                    Some(address) => vec![address],
                    None => {
                        until(self.clock.as_deref(), driver, end, Stage::Resolve, async {
                            socket::resolve(url.host(), url.port())
                                .await
                                .map_err(DialError::Connect)
                        })
                        .await?
                    }
                };
                let socket = until(self.clock.as_deref(), driver, end, Stage::Connect, async {
                    socket::dial(list, driver, self.keepalive)
                        .await
                        .map_err(DialError::Connect)
                })
                .await?;
                until(self.clock.as_deref(), driver, end, Stage::Tls, async {
                    target
                        .origin(socket, policy)
                        .await
                        .map_err(|source| DialError::Tls {
                            certificate: tls::is_certificate_error(&source),
                            source,
                        })
                })
                .await?
            }
        };
        // Either would put the upgrade where it cannot work.
        if transport.forward.is_some() || transport.protocol != Protocol::Http1 {
            return Err(DialError::Connector(HttpError::Protocol));
        }
        Ok(transport.io)
    }

    async fn open(
        &self,
        url: &str,
        handshake: &ClientHandshake,
        driver: Driver,
    ) -> Result<Opened, DialError> {
        let now = now(self.clock.as_deref(), driver);
        let end = now
            .checked_add(self.timeout)
            .unwrap_or_else(|| now + Duration::from_secs(10 * 365 * 86400));
        // All that can be wrong with the request, before anything is dialled.
        let url = WsUrl::parse(url).map_err(DialError::Invalid)?;
        let handshake = if let Some(fill) = &self.entropy {
            let mut nonce = [0; 16];
            fill(&mut nonce).map_err(DialError::Invalid)?;
            handshake.with_fresh_nonce(nonce)
        } else {
            handshake.renewed().map_err(DialError::Invalid)?
        };
        // It is for a proxy, and this request goes to the server.
        if handshake.has_header("proxy-authorization") {
            return Err(DialError::Invalid(HandshakeError::ProxyCredentialToServer));
        }
        let mut request = Vec::new();
        handshake
            .write_request(url.authority(), url.target(), &mut request)
            .map_err(DialError::Invalid)?;
        let connection = if let Some(fill) = self.entropy.clone() {
            handshake.connection_with_entropy(move |dest| {
                fill(dest).map_err(|_| crate::WsError::RandomUnavailable)
            })
        } else {
            handshake.connection()
        }
        .map_err(DialError::ConnectionSetup)?;

        let mut io = self.connect(&url, driver, end).await?;
        let (protocol, leftover) = until(
            self.clock.as_deref(),
            driver,
            end,
            Stage::Upgrade,
            upgrade(&mut io, &request, &handshake),
        )
        .await?;
        Ok(Opened {
            io,
            leftover,
            connection,
            protocol,
        })
    }
}

/// The URL as the connector and the proxy rules see it. `None` if `Url` reads
/// another host out of it than [`WsUrl`] did: the route would be chosen for
/// one server and the credentials meant for the other. The connector API
/// takes a WHATWG URL, while the upgrade request uses the original target
/// bytes, including dot segments and percent-encoding.
fn http_url(url: &WsUrl) -> Option<Url> {
    let scheme = if url.is_secure() { "https" } else { "http" };
    // budget: caller: the caller's URL
    let text = format!("{scheme}://{}{}", url.authority(), url.target());
    let mapped = Url::parse(&text).ok()?;
    let host = mapped.host_str()?.trim_matches(['[', ']']);
    let same = match (host.parse::<IpAddr>(), url.host().parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        (Err(_), Err(_)) => host.eq_ignore_ascii_case(url.host()),
        _ => false,
    };
    (same && mapped.port_or_known_default() == Some(url.port())).then_some(mapped)
}

fn now(clock: Option<&dyn Clock>, driver: Driver) -> Instant {
    match (clock, driver) {
        (Some(clock), _) => clock.now(),
        #[cfg(feature = "tokio")]
        (None, Driver::Tokio) => ::tokio::time::Instant::now().into_std(),
        (None, Driver::Blocking) => Instant::now(),
    }
}

async fn until<T>(
    clock: Option<&dyn Clock>,
    driver: Driver,
    end: Instant,
    stage: Stage,
    work: impl Future<Output = Result<T, DialError>>,
) -> Result<T, DialError> {
    if now(clock, driver) >= end {
        return Err(DialError::Timeout(stage));
    }
    future::or(work, async {
        match (clock, driver) {
            (Some(clock), _) => clock.sleep_until(end).await,
            #[cfg(feature = "tokio")]
            (None, Driver::Tokio) => ::tokio::time::sleep_until(end.into()).await,
            (None, Driver::Blocking) => {
                async_io::Timer::at(end).await;
            }
        }
        Err(DialError::Timeout(stage))
    })
    .await
}

/// Sends the request and reads up to the end of the final response head.
/// Returns the subprotocol and the bytes that followed the head.
async fn upgrade(
    io: &mut Box<dyn Duplex>,
    mut request: &[u8],
    handshake: &ClientHandshake,
) -> Result<(Option<String>, Vec<u8>), DialError> {
    poll_fn(|cx| {
        while !request.is_empty() {
            match ready!(Pin::new(&mut *io).poll_write(cx, request)) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => request = request.get(n..).unwrap_or(&[]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Pin::new(&mut *io).poll_flush(cx)
    })
    .await
    .map_err(DialError::Io)?;

    let mut buf = Vec::new();
    let mut scan = head::Scan::default();
    // Interim responses share the budget of one head.
    let mut interim = 0;
    let mut chunk = [0; HEAD_CHUNK];
    loop {
        let read = poll_fn(|cx| Pin::new(&mut *io).poll_read(cx, &mut chunk)).await;
        match read {
            Ok(0) => return Err(DialError::Io(io::ErrorKind::UnexpectedEof.into())),
            // budget: max_head: the loop ends at `MAX_HEAD` (`HeadTooLarge`),
            // so this holds at most that plus one read.
            Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DialError::Io(e)),
        }
        while let Some(head) = head::split_resume(&mut scan, &buf).map_err(DialError::Handshake)? {
            let len = head.len;
            let status = head::status_line(head.first)
                .ok_or(DialError::Handshake(HandshakeError::MalformedHead))?;
            if interim + len > MAX_HEAD {
                return Err(DialError::Handshake(HandshakeError::HeadTooLarge));
            }
            match status {
                101 => {
                    let verified = handshake
                        .verify(status, head.fields())
                        .map_err(DialError::Handshake)?;
                    let protocol = verified.protocol.map(str::to_owned);
                    return Ok((protocol, buf.split_off(len)));
                }
                // RFC 9110 section 15.2: any number may precede the answer.
                100..=199 => {
                    interim += len;
                    buf.drain(..len);
                    scan = head::Scan::default();
                }
                _ => {
                    buf.truncate(len);
                    return Err(DialError::Refused(Refusal { status, head: buf }));
                }
            }
        }
    }
}

struct Opened {
    io: Box<dyn Duplex>,
    leftover: Vec<u8>,
    connection: Connection,
    protocol: Option<String>,
}

/// What was going on when the time ran out.
///
/// # Examples
///
/// See [`DialError`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    /// The name lookup.
    Resolve,
    /// The TCP connection.
    Connect,
    /// The TLS handshake with the server.
    Tls,
    /// The connector, which does all of the above and the proxy's part. Its
    /// own limit counts too.
    Connector,
    /// The WebSocket request and its response.
    Upgrade,
}

/// Why no connection was opened. No message quotes the URL or a header.
///
/// # Examples
///
/// ```
/// use straumr_ws::{ClientHandshake, DialError, Dialer, HandshakeError, blocking};
///
/// match blocking::dial("http://a.example/", &ClientHandshake::new(), &Dialer::new()) {
///     Err(DialError::Invalid(e)) => assert_eq!(e, HandshakeError::InvalidScheme),
///     Err(DialError::Refused(r)) if r.status() == 401 => println!("log in again"),
///     Err(DialError::Tls { certificate: true, .. }) => println!("not trusted"),
///     Err(DialError::Timeout(stage)) => println!("too slow: {stage:?}"),
///     other => println!("{other:?}"),
/// }
/// ```
#[non_exhaustive]
#[derive(Debug)]
pub enum DialError {
    /// The URL or the request cannot be sent. Nothing was dialled.
    Invalid(HandshakeError),
    /// The WebSocket connection could not be initialized.
    ConnectionSetup(crate::WsError),
    /// The name lookup or the TCP connection failed.
    Connect(io::Error),
    /// TLS with the server failed.
    Tls {
        /// The cause.
        source: io::Error,
        /// The server could not be authenticated.
        certificate: bool,
    },
    /// The connector failed, in its own words. `ProxyConnector::on_failure`
    /// hears more than fits here.
    Connector(straumr_http::Error),
    /// The server answered with something other than `101`. Redirects are not
    /// followed.
    Refused(Refusal),
    /// The server's answer is not HTTP/1.1, or a `101` that breaks the rules.
    Handshake(HandshakeError),
    /// The stream broke during the upgrade.
    Io(io::Error),
    /// [`Dialer::with_timeout`] passed.
    Timeout(Stage),
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "invalid request: {e}"),
            Self::ConnectionSetup(e) => write!(f, "WebSocket setup failed: {e}"),
            Self::Connect(e) => write!(f, "connection failed: {e}"),
            Self::Tls {
                source,
                certificate: true,
            } => write!(f, "the server is not trusted: {source}"),
            Self::Tls { source, .. } => write!(f, "TLS failed: {source}"),
            Self::Connector(e) => write!(f, "connector: {e}"),
            Self::Refused(r) => write!(f, "the server answered {} instead of 101", r.status),
            Self::Handshake(e) => write!(f, "handshake: {e}"),
            Self::Io(e) => write!(f, "the stream broke during the upgrade: {e}"),
            Self::Timeout(stage) => f.write_str(match stage {
                Stage::Resolve => "timed out looking up the host",
                Stage::Connect => "timed out connecting",
                Stage::Tls => "timed out in the TLS handshake",
                Stage::Connector => "timed out in the connector",
                Stage::Upgrade => "timed out waiting for the upgrade",
            }),
        }
    }
}

impl std::error::Error for DialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(e) | Self::Handshake(e) => Some(e),
            Self::Connect(e) | Self::Io(e) | Self::Tls { source: e, .. } => Some(e),
            Self::Connector(e) => Some(e),
            Self::ConnectionSetup(e) => Some(e),
            Self::Refused(_) | Self::Timeout(_) => None,
        }
    }
}

/// The server's answer when it did not switch protocols: its status and
/// header fields. The body is not read.
///
/// # Examples
///
/// ```no_run
/// # use straumr_ws::{ClientHandshake, DialError, Dialer, blocking};
/// # let result = blocking::dial("ws://a.example/", &ClientHandshake::new(), &Dialer::new());
/// if let Err(DialError::Refused(refusal)) = result {
///     println!("{} {:?}", refusal.status(), refusal.header("retry-after"));
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Refusal {
    status: u16,
    /// A head that was read without error.
    head: Vec<u8>,
}

impl Refusal {
    /// The HTTP status.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The header fields in order, names as the server wrote them.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    pub fn headers(&self) -> impl Iterator<Item = (&str, &[u8])> {
        let head = head::split(&self.head).ok().flatten();
        head.into_iter().flat_map(|h| h.fields())
    }

    /// The first field called `name`, in any case.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }
}

/// Header names only: a value can be a cookie.
impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // budget: max_head: the names in one head
        let names: Vec<&str> = self.headers().map(|(name, _)| name).collect();
        f.debug_struct("Refusal")
            .field("status", &self.status)
            .field("headers", &names)
            .finish()
    }
}

pub(crate) mod blocking {
    use super::*;
    use crate::blocking::WebSocket;

    /// Opens a connection to a `ws://` or `wss://` URL and returns it ready
    /// to use, with the subprotocol the server selected.
    ///
    /// `handshake` carries the subprotocols, headers, `Origin`, limits and
    /// keepalive. It can be used again: every call sends a fresh nonce in
    /// place of its own.
    ///
    /// The deadline of `dialer` ends with this call. To have the keepalive
    /// tick, set [`Stream::set_read_timeout`] on
    /// [`get_mut`](WebSocket::get_mut).
    ///
    /// # Errors
    ///
    /// [`DialError`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, Dialer, Message, blocking};
    ///
    /// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    /// # let addr = listener.local_addr()?;
    /// # let server = std::thread::spawn(move || {
    /// #     let mut ws = blocking::accept(listener.accept().unwrap().0).unwrap();
    /// #     ws.send_text("hello").unwrap();
    /// # });
    /// let url = format!("ws://{addr}/devtools/page/1");
    /// let (mut ws, _) = blocking::dial(&url, &ClientHandshake::new(), &Dialer::new())?;
    /// assert_eq!(ws.read()?, Message::text("hello"));
    /// # server.join().unwrap();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn dial(
        url: &str,
        handshake: &ClientHandshake,
        dialer: &Dialer,
    ) -> Result<(WebSocket<Stream>, Option<String>), DialError> {
        let opened = future::block_on(dialer.open(url, handshake, Driver::Blocking))?;
        let stream = Stream {
            io: opened.io,
            read_timeout: None,
            write_timeout: None,
        };
        let ws = if let Some(clock) = dialer.clock.clone() {
            WebSocket::from_upgraded_with_clock(
                stream,
                &opened.leftover,
                opened.connection,
                move || clock.now(),
            )
        } else {
            WebSocket::from_upgraded(stream, &opened.leftover, opened.connection)
        };
        Ok((ws, opened.protocol))
    }

    /// The stream of a connection made by [`dial`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use straumr_ws::{ClientHandshake, Dialer, blocking};
    /// use std::time::Duration;
    ///
    /// let (mut ws, _) = blocking::dial("ws://a.example/", &ClientHandshake::new(), &Dialer::new())?;
    /// ws.get_mut().set_read_timeout(Some(Duration::from_secs(5)));
    /// match ws.read() {
    ///     Err(e) if e.is_timeout() => println!("nothing yet"),
    ///     other => println!("{other:?}"),
    /// }
    /// # Ok::<(), straumr_ws::DialError>(())
    /// ```
    pub struct Stream {
        io: Box<dyn Duplex>,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    impl fmt::Debug for Stream {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Stream")
                .field("read_timeout", &self.read_timeout)
                .field("write_timeout", &self.write_timeout)
                .finish_non_exhaustive()
        }
    }

    impl Stream {
        /// The longest one read waits, after which it is
        /// [`TimedOut`](io::ErrorKind::TimedOut) and can be made again.
        ///
        /// # Examples
        ///
        /// See [`Stream`].
        pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
            self.read_timeout = timeout;
        }

        /// The same for one write or flush. A write that timed out took no
        /// bytes.
        ///
        /// # Examples
        ///
        /// See [`Stream`].
        pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
            self.write_timeout = timeout;
        }

        /// Ends the stream: a TLS close, then that of the socket, within the
        /// write timeout. For after [`WebSocket::finish`].
        ///
        /// # Errors
        ///
        /// What the stream reports, or a timeout.
        ///
        /// # Examples
        ///
        /// ```no_run
        /// # use straumr_ws::{ClientHandshake, Dialer, blocking};
        /// let (mut ws, _) = blocking::dial("ws://a.example/", &ClientHandshake::new(), &Dialer::new())?;
        /// ws.finish()?;
        /// ws.into_inner().shutdown()?;
        /// # Ok::<(), Box<dyn std::error::Error>>(())
        /// ```
        pub fn shutdown(&mut self) -> io::Result<()> {
            let io = &mut self.io;
            match wait(self.write_timeout, |cx| Pin::new(&mut *io).poll_close(cx)) {
                // The peer closed first: nothing is left to shut down.
                Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
                result => result,
            }
        }
    }

    /// Only a poll is ever abandoned, and one that was pending did nothing.
    fn wait<T>(
        timeout: Option<Duration>,
        poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> io::Result<T> {
        let work = poll_fn(poll);
        match timeout {
            None => future::block_on(work),
            Some(timeout) => future::block_on(future::or(work, async {
                async_io::Timer::after(timeout).await;
                Err(io::ErrorKind::TimedOut.into())
            })),
        }
    }

    impl io::Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let io = &mut self.io;
            wait(self.read_timeout, |cx| {
                Pin::new(&mut *io).poll_read(cx, buf)
            })
        }
    }

    impl io::Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let io = &mut self.io;
            wait(self.write_timeout, |cx| {
                Pin::new(&mut *io).poll_write(cx, buf)
            })
        }

        fn flush(&mut self) -> io::Result<()> {
            let io = &mut self.io;
            wait(self.write_timeout, |cx| Pin::new(&mut *io).poll_flush(cx))
        }
    }
}

#[cfg(feature = "tokio")]
pub(crate) mod tokio {
    use super::*;
    use crate::tokio::WebSocket;
    use ::tokio::io::ReadBuf;

    /// Opens a connection to a `ws://` or `wss://` URL and returns it ready
    /// to use, with the subprotocol the server selected. Call it in a runtime
    /// with IO enabled. Dropping the future gives up the attempt.
    ///
    /// `handshake` carries the subprotocols, headers, `Origin`, limits and
    /// keepalive. It can be used again: every call sends a fresh nonce in
    /// place of its own.
    ///
    /// # Errors
    ///
    /// [`DialError`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, Dialer, Message, tokio as ws};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    /// # let addr = listener.local_addr()?;
    /// # let server = tokio::spawn(async move {
    /// #     let mut ws = ws::accept(listener.accept().await.unwrap().0).await.unwrap();
    /// #     ws.send("hello").await.unwrap();
    /// # });
    /// let request = ClientHandshake::new().with_header("authorization", b"Bearer t0k3n");
    /// let (mut ws, _) = ws::dial(&format!("ws://{addr}/ws"), &request, &Dialer::new()).await?;
    /// assert_eq!(ws.recv().await.transpose()?, Some(Message::text("hello")));
    /// # server.await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dial(
        url: &str,
        handshake: &ClientHandshake,
        dialer: &Dialer,
    ) -> Result<(WebSocket<Stream>, Option<String>), DialError> {
        let opened = dialer.open(url, handshake, Driver::Tokio).await?;
        let stream = Stream(opened.io);
        let ws = WebSocket::from_upgraded(stream, &opened.leftover, opened.connection);
        Ok((ws, opened.protocol))
    }

    /// The stream of a connection made by [`dial`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::tokio::{Stream, WebSocket};
    ///
    /// struct Push {
    ///     socket: WebSocket<Stream>,
    /// }
    /// ```
    pub struct Stream(Box<dyn Duplex>);

    impl fmt::Debug for Stream {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Stream").finish_non_exhaustive()
        }
    }

    impl ::tokio::io::AsyncRead for Stream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = ready!(Pin::new(&mut self.0).poll_read(cx, buf.initialize_unfilled()))?;
            buf.advance(n);
            Poll::Ready(Ok(()))
        }
    }

    impl ::tokio::io::AsyncWrite for Stream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_close(cx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_url_names_the_same_server() {
        for (ws, http) in [
            ("ws://A.example/x?y", "http://a.example/x?y"),
            ("wss://a.example:8443", "https://a.example:8443/"),
            ("ws://a.example:443/", "http://a.example:443/"),
            ("wss://[::ffff:1.2.3.4]/", "https://[::ffff:102:304]/"),
            ("ws://127.0.0.1:9222/d", "http://127.0.0.1:9222/d"),
        ] {
            let mapped = http_url(&WsUrl::parse(ws).unwrap());
            assert_eq!(mapped.unwrap().as_str(), http);
        }
    }

    #[test]
    fn test_dial_types_are_send_and_sync() {
        fn both<T: Send + Sync>() {}
        fn send<T: Send>(_: &T) {}
        both::<Dialer>();
        both::<DialError>();
        send(&Dialer::new().open("", &ClientHandshake::new(), Driver::Blocking));
    }
}
