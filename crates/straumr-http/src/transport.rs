//! Route and negotiation boundary. A connector is fixed for a pool's lifetime.
use super::*;
use futures_lite::{AsyncRead, AsyncWrite};
use std::{net::SocketAddr, pin::Pin, sync::Arc};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Protocol {
    #[default]
    Http1,
    Http2,
}

impl Protocol {
    const fn alpn(self) -> &'static [u8] {
        match self {
            Self::Http1 => straumr_tls::ALPN_HTTP_11,
            Self::Http2 => b"h2",
        }
    }
    fn offers(self) -> &'static [Self] {
        match self {
            Self::Http1 => &[Self::Http1],
            Self::Http2 => &[Self::Http2, Self::Http1],
        }
    }
    fn negotiated(self, selection: Option<&[u8]>) -> io::Result<Self> {
        let Some(selected) = selection else {
            return Ok(Self::Http1);
        };
        self.offers()
            .iter()
            .copied()
            .find(|protocol| protocol.alpn() == selected)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }
}

/// Whether a connector may use absolute-form HTTP forwarding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteRequirement {
    Any,
    Tunnel,
}

#[derive(Clone)]
pub struct Target {
    pub origin: OriginHost,
    pub address: Option<SocketAddr>,
    pub protocol: Protocol,
    /// As [`Config::tcp_keepalive`].
    pub keepalive: Option<Duration>,
    pub driver: Driver,
    /// The time for resolution, every route and both TLS layers together,
    /// with the clock that all of them are judged by.
    pub deadline: Cutoff,
    /// The stream will carry more than HTTP, such as a WebSocket after its
    /// upgrade. A proxy has to tunnel it, so `Transport::forward` stays empty.
    pub requirement: RouteRequirement,
}
/// URL host views for HTTP, DNS and certificate matching. The wire
/// authority includes IPv6 brackets and the explicit non-default port.
/// Only certificate matching removes the DNS root label.
#[derive(Clone)]
pub struct OriginHost(Arc<Endpoint>);

struct Endpoint {
    url: Url,
    authority: straumr_http_core::grammar::OwnedAuthority,
}

impl OriginHost {
    /// Bind the authority to this immutable URL before routing. All sessions
    /// and connector attempts for this hop share the same parsed endpoint.
    pub fn from_url(url: Url) -> Option<Self> {
        // Reject a second root label before the TLS layer can independently
        // strip another dot from an already normalized reference name.
        let host = url.host_str()?;
        if host == "." || host.ends_with("..") {
            return None;
        }
        let text = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let authority = straumr_http_core::grammar::OwnedAuthority::parse(text.to_owned())?;
        Some(Self(Arc::new(Endpoint { url, authority })))
    }

    pub fn url(&self) -> &Url {
        &self.0.url
    }
    pub fn authority(&self) -> straumr_http_core::Authority<'_> {
        self.0.authority.view()
    }
    pub fn dial_host(&self) -> &str {
        let raw = self.url().host_str().expect("validated URL host");
        match self.authority().endpoint().host {
            straumr_http_core::grammar::Host::V6(_) => &raw[1..raw.len() - 1],
            _ => raw,
        }
    }
    pub fn tls_name(&self) -> &str {
        let name = self.dial_host();
        name.strip_suffix('.').unwrap_or(name)
    }
    pub fn loopback(&self) -> Option<straumr_http_core::grammar::Loopback> {
        self.authority()
            .endpoint()
            .host
            .map_name(|_| self.dial_host())
            .loopback()
    }
}

pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
/// A single forward exchange. Credentials stay outside the origin request.
pub trait ForwardProxy: Send {
    /// The `Proxy-Authorization` value for a request with this method and
    /// absolute-form target. Digest answers each request on its own.
    fn authorization(&self, method: &http::Method, uri: &str) -> Option<HeaderValue>;

    /// Builds credentials or reports a local failure before sending the request.
    fn try_authorization(&self, method: &http::Method, uri: &str) -> Result<Option<HeaderValue>> {
        Ok(self.authorization(method, uri))
    }
    fn before_write(&mut self) -> Result<()>;
    /// `challenges` are the response's `Proxy-Authenticate` values.
    fn response(&mut self, status: straumr_http_core::Status, challenges: &[&[u8]]) -> Result<()>;
}
pub struct Transport {
    pub forward: Option<Box<dyn ForwardProxy>>,
    pub io: Box<dyn Duplex>,
    pub protocol: Protocol,
}
/// A lookup used by the built-in direct connectors for unpinned hosts.
pub type Resolve = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;
pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> Resolve;
}

pub type Connect = Pin<Box<dyn Future<Output = Result<Transport>> + Send>>;
pub type ConnectUntil<'a> = Pin<Box<dyn Future<Output = Result<Transport>> + Send + 'a>>;
/// Establish a ready origin stream. A TLS connector authenticates the URL
/// host even if the physical address is overridden. Proxy setup, including
/// any CONNECT negotiation, finishes before returning.
pub trait Connector: Send + Sync {
    /// Separate origin pool entries when a route can depend on the path.
    fn path_dependent(&self, _url: &Url) -> bool {
        false
    }
    /// This may leave it to [`Self::connect_until`] to end it at the target's
    /// deadline.
    fn connect(&self, target: Target) -> Connect;

    /// Enforce the target deadline. Custom connectors own their DNS policy.
    ///
    /// A connector that needs to report which step timed out can enforce
    /// the deadline at each step. The HTTP client leaves that reporting to
    /// the connector, so an override must end the wait itself. The request's
    /// total timeout can still cancel the dial before it reports anything.
    fn connect_until<'a>(
        &'a self,
        target: Target,
        _resolver: Option<&'a dyn Resolver>,
        _limits: &'a ClientLimits,
    ) -> ConnectUntil<'a> {
        Box::pin(async move {
            let deadline = target.deadline.clone();
            deadline
                .race(
                    async { self.connect(target).await },
                    Error::timeout(ConnectStage::Connector),
                )
                .await
                .map_err(Error::connector_failure)
        })
    }
}

/// Plain TCP only.
pub struct Tcp;
impl Connector for Tcp {
    fn connect(&self, target: Target) -> Connect {
        Box::pin(async move {
            Tcp.connect_until(target, None, &ClientLimits::default())
                .await
        })
    }

    fn connect_until<'a>(
        &'a self,
        target: Target,
        resolver: Option<&'a dyn Resolver>,
        limits: &'a ClientLimits,
    ) -> ConnectUntil<'a> {
        Box::pin(async move {
            if target.origin.url().scheme() != "http" {
                return Err(Error::new(ErrorKind::Connect));
            }
            let io = target.dial(resolver, limits).await?;
            Ok(Transport::origin(io, target.protocol))
        })
    }
}

/// Direct HTTP and authenticated HTTPS, without proxy discovery.
#[derive(Default, Clone)]
pub struct Direct(pub TlsPolicy);
impl Connector for Direct {
    fn connect(&self, target: Target) -> Connect {
        let direct = self.clone();
        Box::pin(async move {
            direct
                .connect_until(target, None, &ClientLimits::default())
                .await
        })
    }

    fn connect_until<'a>(
        &'a self,
        target: Target,
        resolver: Option<&'a dyn Resolver>,
        limits: &'a ClientLimits,
    ) -> ConnectUntil<'a> {
        Box::pin(async move {
            target
                .validate_origin_scheme()
                .map_err(|e| Error::with_source(ErrorKind::Invalid, e))?;
            let io = target.dial(resolver, limits).await?;
            if target.origin.url().scheme() == "http" {
                return Ok(Transport::origin(io, target.protocol));
            }
            target
                .phase(ConnectStage::Tls, target.origin(io, &self.0))
                .await
        })
    }
}
/// Every connection goes to one Unix socket, such as a local daemon's API.
/// The URL still names the host, which the request carries in `Host`, and an
/// `https` URL still authenticates that host with the TLS policy. Timeouts
/// apply as over TCP. The socket path replaces the TCP address, and TCP
/// keepalive has no effect on a Unix socket.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct Unix {
    path: std::path::PathBuf,
    tls: TlsPolicy,
}
#[cfg(unix)]
impl Unix {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            tls: TlsPolicy::default(),
        }
    }
    /// The policy for `https` URLs over the socket.
    pub fn with_tls(self, tls: TlsPolicy) -> Self {
        Self { tls, ..self }
    }
}
#[cfg(unix)]
impl Connector for Unix {
    fn connect(&self, target: Target) -> Connect {
        let (path, tls) = (self.path.clone(), self.tls.clone());
        Box::pin(async move {
            target
                .validate_origin_scheme()
                .map_err(|e| Error::with_source(ErrorKind::Invalid, e))?;
            let io: Box<dyn Duplex> = match target.driver {
                #[cfg(feature = "blocking")]
                Driver::Blocking => Box::new(
                    async_net::unix::UnixStream::connect(&path)
                        .await
                        .map_err(|e| Error::with_source(ErrorKind::Connect, e))?,
                ),
                #[cfg(feature = "tokio")]
                Driver::Tokio => {
                    use tokio_util::compat::TokioAsyncReadCompatExt;
                    let s = tokio::net::UnixStream::connect(&path)
                        .await
                        .map_err(|e| Error::with_source(ErrorKind::Connect, e))?;
                    Box::new(s.compat())
                }
            };
            target.origin(io, &tls).await.map_err(|e| {
                Error::with_connect_source(ErrorKind::origin_tls(&e), ConnectStage::Tls, e)
            })
        })
    }
}
impl Transport {
    pub fn origin(io: impl Duplex + 'static, protocol: Protocol) -> Self {
        Self {
            io: Box::new(io),
            protocol,
            forward: None,
        }
    }
}
impl Target {
    async fn resolve(
        &self,
        resolver: Option<&dyn Resolver>,
        dns: &socket::DnsPool,
    ) -> io::Result<Vec<SocketAddr>> {
        let host = self.origin.dial_host();
        let port = self
            .origin
            .url()
            .port_or_known_default()
            .ok_or(io::ErrorKind::InvalidInput)?;
        if let Some(resolver) = resolver {
            resolver.resolve(host, port).await
        } else {
            let waits = socket::Waits::default();
            Ok(dns.resolve(host, port, &waits).await?)
        }
    }

    async fn dial(
        &self,
        resolver: Option<&dyn Resolver>,
        limits: &ClientLimits,
    ) -> Result<socket::Socket> {
        let list = match self.address {
            Some(addr) => vec![addr],
            None => {
                self.phase(ConnectStage::Resolve, self.resolve(resolver, &limits.dns))
                    .await?
            }
        };
        let mut expired = false;
        let dialled = self
            .phase(ConnectStage::Tcp, async {
                let waits = socket::Waits::default();
                let socket = socket::dial_with_delay(
                    list,
                    self.driver,
                    self.keepalive,
                    limits.attempt_delay,
                    &self.deadline,
                    &waits,
                )
                .await;
                expired = matches!(socket, Err(socket::DialError::Expired));
                Ok(socket?)
            })
            .await;
        if expired {
            return Err(Error::timeout(ConnectStage::Tcp));
        }
        dialled
    }

    async fn phase<T>(
        &self,
        stage: ConnectStage,
        work: impl Future<Output = io::Result<T>>,
    ) -> Result<T> {
        self.deadline
            .race(
                async {
                    work.await.map_err(|e| {
                        let kind = match stage {
                            ConnectStage::Tls => ErrorKind::origin_tls(&e),
                            _ => ErrorKind::Connect,
                        };
                        Error::with_connect_source(kind, stage, e)
                    })
                },
                Error::timeout(stage),
            )
            .await
    }

    fn validate_origin_scheme(&self) -> io::Result<()> {
        match self.origin.url().scheme() {
            "http" | "https" => Ok(()),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    /// Apply the same origin authentication and ALPN to direct and tunneled IO.
    pub async fn origin(
        &self,
        io: impl Duplex + 'static,
        policy: &TlsPolicy,
    ) -> io::Result<Transport> {
        self.validate_origin_scheme()?;
        if self.origin.url().scheme() == "http" {
            return Ok(Transport::origin(io, self.protocol));
        }
        let offer: Vec<_> = self
            .protocol
            .offers()
            .iter()
            .copied()
            .map(Protocol::alpn)
            .collect();
        let tls = policy.connect(io, self.origin.tls_name(), &offer).await?;
        let protocol = self.protocol.negotiated(tls.protocol())?;
        Ok(Transport::origin(tls, protocol))
    }
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use crate::*;
    use futures_lite::future;
    use std::sync::Arc;
    #[test]
    fn origin_views_keep_wire_and_dial_identity() {
        assert!(OriginHost::from_url(Url::parse("https://example.test../").unwrap()).is_none());
        for (url, authority, dial, tls) in [
            (
                "https://A.Example.:8443/",
                "a.example.:8443",
                "a.example.",
                "a.example",
            ),
            ("https://[::1]:444/", "[::1]:444", "::1", "::1"),
            ("http://127.1/", "127.0.0.1", "127.0.0.1", "127.0.0.1"),
        ] {
            let host = OriginHost::from_url(Url::parse(url).unwrap()).unwrap();
            assert_eq!(host.authority().as_str(), authority);
            assert_eq!(host.dial_host(), dial);
            assert_eq!(host.tls_name(), tls);
        }
    }

    #[test]
    fn alpn_selection_follows_the_protocol_offer() {
        for protocol in [Protocol::Http1, Protocol::Http2] {
            assert_eq!(protocol.negotiated(None).unwrap(), Protocol::Http1);
            for &offered in protocol.offers() {
                assert_eq!(protocol.negotiated(Some(offered.alpn())).unwrap(), offered);
            }
            assert!(protocol.negotiated(Some(b"h3")).is_err());
        }
        assert!(Protocol::Http1.negotiated(Some(b"h2")).is_err());
        assert_eq!(
            Protocol::Http2.offers(),
            &[Protocol::Http2, Protocol::Http1]
        );
    }

    fn run(connector: &dyn Connector, target: Target) -> Result<Transport> {
        future::block_on(connector.connect_until(target, None, &ClientLimits::default()))
    }

    struct FailingConnector(Error);

    impl Connector for FailingConnector {
        fn connect(&self, _: Target) -> Connect {
            let error = self.0.clone();
            Box::pin(async move { Err(error) })
        }
    }

    fn target(url: &str) -> Target {
        Target {
            origin: OriginHost::from_url(Url::parse(url).unwrap()).unwrap(),
            address: Some("127.0.0.1:1".parse().unwrap()),
            protocol: Protocol::Http1,
            keepalive: None,
            driver: Driver::Blocking,
            deadline: Cutoff::after(Driver::Blocking.clock(), Duration::from_secs(1)),
            requirement: RouteRequirement::Any,
        }
    }

    #[test]
    fn bracketed_ipv6_origin_checks_ip_san_without_sni() {
        use std::net::TcpListener;
        use straumr_tls::{
            tls::{
                AlertDescription, Config, Connection, Error as TlsError, RootCertStore, SigningKey,
            },
            x509::{Certificate, Time, Validity},
        };

        // Route both URLs to one local socket so the test needs no IPv6
        // interface and cannot authenticate the dial address by accident.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2044, 1, 1, 0, 0, 0),
        );
        let (cert, key) = Certificate::loopback_server(&validity, &["2001:db8::1"]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(cert.to_der().to_vec()).unwrap();
        let server = Config::builder()
            .os_rng()
            .identity(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key))
            .build()
            .unwrap();
        let peer = std::thread::spawn(move || {
            let accept = || {
                let socket = listener.accept().unwrap().0;
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                TlsStream::new(socket, Connection::server(&server).unwrap())
            };
            assert_eq!(accept().unwrap().connection().peer_server_name(), None);
            let error = accept().unwrap_err();
            assert_eq!(
                error.get_ref().unwrap().downcast_ref::<TlsError>(),
                Some(&TlsError::AlertReceived(AlertDescription::BadCertificate))
            );
        });
        let direct = Direct(TlsPolicy::with_roots(roots));
        let open = |url| {
            let mut request = target(url);
            request.address = Some(address);
            run(&direct, request)
        };
        drop(open("https://[2001:db8::1]/").unwrap());
        let Err(error) = open("https://[2001:db8::2]/") else {
            panic!("wrong IP accepted")
        };
        assert_eq!(
            error.kind(),
            ErrorKind::OriginCertificate(AlertDescription::BadCertificate)
        );
        assert_eq!(error.connect_stage(), Some(ConnectStage::Tls));
        let source = std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap();
        assert_eq!(
            TlsError::of(source)
                .and_then(TlsError::certificate)
                .map(straumr_tls::tls::CertificateError::reason),
            Some(&straumr_tls::tls::CertificateReason::NameMismatch)
        );
        peer.join().unwrap();
    }

    #[test]
    fn connector_timeout_uses_kind_and_stage_even_with_a_source() {
        let source = || io::Error::from(io::ErrorKind::TimedOut);
        for (error, stage) in [
            (
                Error::with_source(ErrorKind::ConnectTimeout, source()),
                ConnectStage::Connector,
            ),
            (
                Error::with_connect_source(ErrorKind::ConnectTimeout, ConnectStage::Tls, source()),
                ConnectStage::Tls,
            ),
        ] {
            let route = FailingConnector(error);
            assert!(matches!(
                run(&route, target("https://example.test")),
                Err(error) if error.kind() == ErrorKind::ConnectTimeout && error.connect_stage() == Some(stage)
            ));
        }
        let error = Error::with_source(ErrorKind::Connect, source());
        let route = FailingConnector(error);
        assert!(matches!(
            run(&route, target("https://example.test")),
            Err(error) if error.kind() == ErrorKind::Connect
        ));
    }

    /// Without a client around it, too: the target says whose time it is.
    #[test]
    fn the_built_in_connectors_judge_the_deadline_on_its_own_clock() {
        struct Behind(Instant);
        impl Clock for Behind {
            fn now(&self) -> Instant {
                self.0
            }
            fn sleep_until(&self, _: Instant) -> Sleep {
                Box::pin(future::pending())
            }
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let short = Duration::from_millis(20);
        let clock = Arc::new(Behind(Instant::now()));
        std::thread::sleep(short * 2);
        let direct = Direct::default();
        for connector in [&Tcp as &dyn Connector, &direct] {
            for (left, open) in [(short, true), (Duration::ZERO, false)] {
                let mut target = target("http://example.test");
                target.address = Some(listener.local_addr().unwrap());
                target.deadline = Cutoff::after(Arc::<Behind>::clone(&clock), left);
                let result = future::block_on(connector.connect(target));
                assert_eq!(result.is_ok(), open);
            }
        }
    }

    #[test]
    fn unsupported_direct_scheme_is_invalid_before_dial() {
        let target = target("ftp://example.test");
        assert!(matches!(
            future::block_on(Direct::default().connect(target.clone())),
            Err(error) if error.kind() == ErrorKind::Invalid
        ));
        assert!(matches!(
            run(&Direct::default(), target),
            Err(error) if error.kind() == ErrorKind::Invalid && std::error::Error::source(&error).and_then(|e| e.downcast_ref::<io::Error>()).is_some_and(|e| e.kind() == io::ErrorKind::InvalidInput)
        ));
    }
}
