//! Route and negotiation boundary. A connector is fixed for a pool's lifetime.
use super::*;

use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use straumr_base::panics::{contain, discard};
use straumr_tls::tls::HandshakeInfo;

/// A local failure at the transport boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportFailure {
    UnexpectedAlpn,
}

impl std::fmt::Display for TransportFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnexpectedAlpn => "TLS selected a protocol outside the HTTP offer",
        })
    }
}
impl std::error::Error for TransportFailure where Self: Send + Sync + 'static {}

mod endpoint;
mod negotiation;
mod stream;
pub use endpoint::*;
pub use negotiation::*;
pub use stream::*;

/// Which routes and protocols the caller can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteRequirement {
    /// Either HTTP version, including absolute-form forwarding for HTTP.
    Any,
    /// Require an origin stream speaking exactly [Target::preferred_protocol].
    Tunnel,
}

#[derive(Clone)]
pub struct Target {
    pub origin: OriginHost,
    pub address: Option<SocketAddr>,
    /// The version to ask for. Over TLS it heads the ALPN offer, with HTTP/1.1 after
    /// HTTP/2, and what the connection speaks is what the server selected: HTTP/1.1
    /// if it selected nothing. An `http` origin is asked nothing, so there this is what
    /// is spoken from the first byte, and HTTP/2 is prior knowledge.
    pub preferred_protocol: Protocol,
    /// For every lookup and every dial on the way to the origin, that of a proxy
    /// included. A connector that has another one do the work passes it on with the
    /// target.
    pub context: DialContext,
    pub driver: Driver,
    /// The time for resolution, every route and both TLS layers together,
    /// with the clock that all of them are judged by.
    pub deadline: Cutoff,
    /// Use [RouteRequirement::Tunnel] for a protocol upgrade such as a
    /// WebSocket. A proxy must tunnel it and the HTTP version must match.
    pub requirement: RouteRequirement,
}
pub type Connect<'a> = Pin<Box<dyn Future<Output = ConnectResult<Transport>> + Send + 'a>>;
/// Establish a ready origin stream. A TLS connector authenticates the URL
/// host even if the physical address is overridden. Proxy setup, including
/// any CONNECT negotiation, finishes before returning.
///
/// Whoever wants a connection calls [`Target::connect`], which holds the connector
/// to the deadline. A connector around another one calls that one's
/// [`connect`](Self::connect) with the target it was given.
pub trait Connector: Send + Sync {
    #[cfg(test)]
    fn concrete_type(&self) -> &'static str {
        std::any::type_name::<Self>()
    }

    /// Validate settings independent of the target without blocking.
    fn check(&self) -> ConnectResult<()> {
        Ok(())
    }

    /// Whether the HTTP client may bypass this connector for direct TCP
    /// under `HttpsOrLoopback`. Return false for a fixed transport such as a
    /// Unix socket. Wrappers should delegate this decision to their connector.
    fn allows_loopback_bypass(&self) -> bool {
        true
    }

    /// Select routing once per request from its origin alone. None permits reuse
    /// across paths. The router sees a path only when the pool cannot reuse a
    /// remembered connection. Wrappers can preserve identity with [Routed::wrap].
    fn router(&self, _origin: RouteOrigin<'_>) -> Option<&dyn Router> {
        None
    }

    /// The [context](Target::context) of the target has what the caller has set for lookups and
    /// dials. A connector that looks names up or dials does it with that.
    ///
    /// It can leave it to [`Target::connect`] to end it at the target's deadline, which
    /// is then a timeout in [`ConnectorStage::Connector`]. One that wants to report which
    /// step ran out of time asks the deadline before each step and ends by itself. It
    /// still can when the deadline is seen to have passed: it is polled once more after
    /// that. Nothing new may begin then, nor in a first poll that comes too late.
    ///
    /// A timeout names its owner with [`ConnectLimit`].
    fn connect(&self, target: Target) -> Connect<'_>;
}

/// Plain TCP only.
pub struct Tcp;
impl Connector for Tcp {
    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let OriginPlan::Plain(protocol) = target.plan() else {
                return Err(ConnectError::new(ConnectReason::UnsupportedScheme));
            };
            let io = target.dial().await?;
            Ok(Transport::origin(io, protocol))
        })
    }
}

/// Direct HTTP and authenticated HTTPS, without proxy discovery.
#[derive(Default, Clone)]
pub struct Direct(pub TlsPolicy);
impl Connector for Direct {
    fn check(&self) -> ConnectResult<()> {
        check_policy(&self.0)
    }

    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            // First, so that a policy that cannot be used reaches nobody.
            let session = target.session(&self.0).await?;
            let io = target.dial().await?;
            target.start(session, io).await
        })
    }
}
/// Every connection goes to one Unix socket, such as a local daemon's API.
/// The URL still names the host, which the request carries in `Host`, and an
/// `https` URL still authenticates that host with the TLS policy. Timeouts
/// apply as over TCP. On Linux, output that waits for a server that has shut down
/// reading fails without one too. The socket path replaces the TCP address, and the
/// [options](DialContext::options) for lookups and TCP have no effect.
#[cfg(unix)]
#[derive(Clone)]
pub struct Unix {
    address: socket2::SockAddr,
    tls: TlsPolicy,
}
/// Without the path.
#[cfg(unix)]
impl std::fmt::Debug for Unix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Unix(..)")
    }
}
#[cfg(unix)]
impl Unix {
    /// Prepare an absolute filesystem path or a Linux/Android abstract
    /// address starting with a zero byte. The listener need not exist yet.
    pub fn new(
        path: impl AsRef<std::path::Path>,
    ) -> std::result::Result<Self, crate::UnixPathError> {
        Ok(Self {
            address: socket::unix_address(path.as_ref())?,
            tls: TlsPolicy::default(),
        })
    }
    /// The policy for `https` URLs over the socket.
    pub fn with_tls(self, tls: TlsPolicy) -> Self {
        Self { tls, ..self }
    }
}
#[cfg(unix)]
impl Connector for Unix {
    fn allows_loopback_bypass(&self) -> bool {
        false
    }

    fn check(&self) -> ConnectResult<()> {
        check_policy(&self.tls)
    }

    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let session = target.session(&self.tls).await?;
            let dial = async {
                socket::connect_unix(&self.address, target.driver)
                    .await
                    .map_err(|e| {
                        ConnectError::from_dial(ConnectorStage::Dial, e, target.deadline.end())
                    })
            };
            let io = target.phase(ConnectorStage::Dial, dial).await?;
            target.start(session, io).await
        })
    }
}
// A worker can start after the timer fires, even after cancellation.
// Attribute the wait to what was happening while there was time left.
impl Target {
    /// Has `connector` open a connection, and gives up at the deadline whatever the
    /// connector does about that. A stream that comes too late is a timeout as well.
    ///
    /// Rejects an incompatible route with [ConnectReason::InvalidRoute] before
    /// reporting a handshake, after one attempt to close the stream. HTTPS requires [Transport::origin_tls] or
    /// [Hop::Opaque] and never permits forwarding.
    ///
    /// The diagnostics hear of a connection with an
    /// [`origin_handshake`](Transport::origin_handshake) here, so a connector around another one
    /// does not call this: see [`Connector`].
    pub async fn connect(self, connector: &dyn Connector) -> ConnectResult<Transport> {
        let deadline = self.deadline.clone();
        let connection = self.context.connection();
        let scheme = self.origin.scheme();
        let requirement = self.requirement;
        let preferred = self.preferred_protocol;
        let transport = held_to(&deadline, connector.connect(self)).await?;
        if let Err(error) = transport.check(scheme, requirement, preferred) {
            transport.abandon();
            return Err(error);
        }
        if let Some(info) = transport.origin_handshake() {
            straumr_diagnostics::report!(crate::telemetry::Event::HttpTlsEstablished {
                connection,
                handshake: info.negotiated,
            });
        }
        Ok(transport)
    }

    /// Set [RouteRequirement::Tunnel] and return only the origin stream and
    /// its security. The caller can start speaking the requested protocol.
    pub async fn connect_tunnel(mut self, connector: &dyn Connector) -> ConnectResult<TunnelParts> {
        self.requirement = RouteRequirement::Tunnel;
        let parts = self.connect(connector).await?.into_parts();
        Ok(TunnelParts {
            io: parts.io,
            security: parts.security,
        })
    }

    async fn dial(&self) -> ConnectResult<socket::Socket> {
        let list = match self.address {
            Some(addr) => socket::Addresses::try_from(vec![addr]).map_err(|e| {
                ConnectError::from_dial(ConnectorStage::Dial, e.into(), self.deadline.end())
            })?,
            None => self
                .context
                .resolve_until(
                    self.origin.dial_host(),
                    self.origin.port(),
                    &self.deadline,
                    &Default::default(),
                )
                .await
                .map_err(|e| {
                    ConnectError::from_dial(ConnectorStage::Resolve, e.into(), self.deadline.end())
                })?,
        };
        self.context
            .dial(list, self.driver, &self.deadline, &Default::default())
            .await
            .map_err(|e| self.dial_failed(e))
    }

    fn dial_failed(&self, error: socket::DialError) -> ConnectError {
        let (stage, end) = (ConnectorStage::Dial, self.deadline.end());
        if matches!(error, socket::DialError::Local(_)) && self.deadline.expired() {
            return ConnectError::spoiled_dial(stage, error, end);
        }
        ConnectError::from_dial(stage, error, end)
    }

    async fn phase<T>(
        &self,
        stage: ConnectorStage,
        work: impl Future<Output = ConnectResult<T>>,
    ) -> ConnectResult<T> {
        let work = async { work.await.map_err(|e| e.at_stage(stage)) };
        self.deadline
            .race(
                work,
                ConnectError::timeout(stage, ConnectLimit::Deadline(self.deadline.end())),
            )
            .await
    }

    /// Cleartext fixes the first protocol byte. TLS makes an ordered offer.
    pub fn plan(&self) -> OriginPlan {
        use straumr_http_core::Transport as Kind;
        match self.origin.scheme().transport() {
            Kind::Plain => OriginPlan::Plain(self.preferred_protocol),
            Kind::Tls => OriginPlan::Tls(TlsOffer {
                origin: self.origin.clone(),
                preferred: self.preferred_protocol,
            }),
        }
    }

    async fn session(&self, policy: &TlsPolicy) -> ConnectResult<OriginSession> {
        match self.plan() {
            OriginPlan::Plain(protocol) => Ok(OriginSession::Plain(protocol)),
            OriginPlan::Tls(offer) => {
                self.phase(ConnectorStage::Tls, async {
                    offer
                        .prepare(policy)
                        .await
                        .map(OriginSession::Tls)
                        .map_err(ConnectError::setup)
                })
                .await
            }
        }
    }
    async fn start(
        &self,
        session: OriginSession,
        io: impl Duplex + 'static,
    ) -> ConnectResult<Transport> {
        match session {
            OriginSession::Plain(protocol) => Ok(Transport::origin(io, protocol)),
            OriginSession::Tls(session) => {
                self.phase(ConnectorStage::Tls, async {
                    session
                        .open(io)
                        .await
                        .map_err(|e| ConnectError::from_tls(TlsPeer::Origin, e))
                })
                .await
            }
        }
    }
}
fn check_policy(policy: &TlsPolicy) -> ConnectResult<()> {
    policy.check().map_err(ConnectError::setup)
}

/// What a connector works on, until the deadline.
pub(crate) async fn held_to<T>(
    deadline: &Cutoff,
    mut work: Pin<Box<dyn Future<Output = ConnectResult<T>> + Send + '_>>,
) -> ConnectResult<T> {
    use futures_lite::future::{or, poll_once};
    let ended = async { Some((&mut work).await) };
    let expired = async {
        deadline.wait().await;
        None
    };
    // Once more after the end was seen: the connector judges the same deadline, and
    // may have looked just before, but it alone knows what it was waiting for.
    let result = match or(ended, expired).await {
        Some(result) => Some(result),
        None => poll_once(&mut work).await,
    };
    match result {
        Some(Err(error)) => Err(error),
        Some(Ok(done)) if !deadline.expired() => Ok(done),
        _ => Err(ConnectError::timeout(
            ConnectorStage::Connector,
            ConnectLimit::Deadline(deadline.end()),
        )),
    }
}

#[cfg(test)]
mod policy_tests {
    use crate::*;
    #[test]
    fn origin_parts_keep_the_authority_separate_from_the_target() {
        use straumr_http_core::Scheme;
        for (authority, target) in [
            ("user@host", "/"),
            ("host:", "/"),
            ("host/path", "/"),
            ("host", "*"),
            ("host", "/#fragment"),
            ("host", "/%xy"),
            ("xn--a", "/"),
        ] {
            assert!(OriginHost::from_parts(Scheme::Https, authority, target).is_err());
        }
        let origin = OriginHost::from_parts(Scheme::Https, "A.test:8443", "//b.test/?q").unwrap();
        assert_eq!(origin.url().as_str(), "https://a.test:8443//b.test/?q");
    }

    #[cfg(feature = "high-level-client")]
    #[test]
    fn route_inputs_are_exactly_the_remembered_scope() {
        let host = |url: &str| OriginHost::from_url(Url::parse(url).unwrap());
        assert!(matches!(
            host("https://u:p@example.test/"),
            Err(InvalidOrigin::Credentials)
        ));
        let a = host("https://example.test/a?one#fragment").unwrap();
        let b = host("https://example.test/a?two").unwrap();
        let c = host("https://example.test/b").unwrap();
        assert_eq!(a.url().as_str(), "https://example.test/a?one");
        assert_eq!(a.route_path().url(), b.route_path().url());
        assert_ne!(a.route_path().url(), c.route_path().url());
        assert_eq!(a.routing_origin().url(), c.routing_origin().url());
    }

    #[test]
    fn origin_ports_agree_across_url_and_authority_parsing() {
        use straumr_http_core::Scheme;
        for (scheme, default) in [(Scheme::Http, 80), (Scheme::Https, 443)] {
            for host in ["example.test", "[::1]"] {
                let zero = format!("{host}:0");
                assert!(OriginHost::from_parts(scheme, &zero, "/").is_err());
                let url = Url::parse(&format!("{}://{zero}/", scheme.as_str())).unwrap();
                assert!(OriginHost::from_url(url).is_err());
                for port in [None, Some(default), Some(4444)] {
                    let authority = port.map_or_else(|| host.to_owned(), |p| format!("{host}:{p}"));
                    let url = Url::parse(&format!("{}://{authority}/", scheme.as_str())).unwrap();
                    assert_eq!(url.port_or_known_default(), Some(port.unwrap_or(default)));
                    for origin in [
                        OriginHost::from_parts(scheme, &authority, "/"),
                        OriginHost::from_url(url),
                    ] {
                        let origin = origin.unwrap();
                        assert_eq!(origin.port(), port.unwrap_or(default));
                        assert_eq!(
                            origin.authority().as_str(),
                            if port == Some(4444) { &authority } else { host }
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn origin_views_keep_wire_and_dial_identity() {
        for url in [
            "ftp://example.test:80/",
            "ws://example.test/",
            "wss://example.test/",
        ] {
            assert!(OriginHost::from_url(Url::parse(url).unwrap()).is_err());
        }
        assert!(OriginHost::from_url(Url::parse("https://example.test../").unwrap()).is_err());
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
        use super::negotiation::Alpn;
        for protocol in [
            Protocol::Http1,
            #[cfg(feature = "h2")]
            Protocol::Http2,
        ] {
            assert_eq!(protocol.negotiated(None).unwrap(), Protocol::Http1);
            for &offered in protocol.offers() {
                assert_eq!(protocol.negotiated(Some(offered.alpn())).unwrap(), offered);
            }
            let e = protocol.negotiated(Some(b"h3")).unwrap_err();
            assert_eq!(
                e.get_ref().unwrap().downcast_ref::<TransportFailure>(),
                Some(&TransportFailure::UnexpectedAlpn)
            );
            assert!(format!("{:?}", crate::SafeDebug(&e)).contains("UnexpectedAlpn"));
        }
        assert!(Protocol::Http1.negotiated(Some(b"h2")).is_err());
        #[cfg(feature = "h2")]
        assert_eq!(
            Protocol::Http2.offers(),
            &[Protocol::Http2, Protocol::Http1]
        );
    }
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use crate::*;

    use futures_lite::future;
    use std::time::{Duration, Instant};
    #[cfg(feature = "high-level-client")]
    use std::{sync::Arc, task::Poll};
    fn run(connector: &dyn Connector, target: Target) -> ConnectResult<Transport> {
        future::block_on(target.connect(connector))
    }

    struct FailingConnector(ConnectError);

    impl Connector for FailingConnector {
        fn connect(&self, _: Target) -> Connect<'_> {
            let error = self.0.clone();
            Box::pin(async move { Err(error) })
        }
    }

    fn target(url: &str) -> Target {
        Target {
            origin: OriginHost::from_url(Url::parse(url).unwrap()).unwrap(),
            address: Some("127.0.0.1:1".parse().unwrap()),
            preferred_protocol: Protocol::Http1,
            context: DialContext::new(DialOptions::default()),
            driver: Driver::Blocking,
            deadline: Cutoff::after(Driver::Blocking.clock(), straumr_test_support::patience()),
            requirement: RouteRequirement::Any,
        }
    }

    #[test]
    fn a_plain_plan_never_calls_a_factory_and_wrapping_keeps_tls_ownership() {
        let policy = TlsPolicy::custom(|_, _| panic!("plain origin"));
        let plain = target("http://example.test/");
        assert!(matches!(
            future::block_on(plain.session(&policy)),
            Ok(OriginSession::Plain(Protocol::Http1))
        ));
        for protocol in [
            Protocol::Http1,
            #[cfg(feature = "h2")]
            Protocol::Http2,
        ] {
            for hop in [Hop::Plain, Hop::Opaque, Hop::ProxyTls] {
                let transport = Transport::tunnel(
                    futures_lite::io::Cursor::new(Vec::<u8>::new()),
                    protocol,
                    hop,
                )
                .wrap(|io| io);
                assert_eq!(transport.protocol(), protocol);
                assert_eq!(
                    transport.tls_peer(),
                    (hop == Hop::ProxyTls).then_some(TlsPeer::Proxy)
                );
                assert!(transport.origin_handshake().is_none());
                assert_eq!(
                    transport.into_parts().security.is_plain(),
                    hop == Hop::Plain
                );
            }
        }
    }
    #[test]
    fn connector_answers_are_checked_against_the_original_target() {
        struct Answer(fn() -> Transport);
        impl Connector for Answer {
            fn connect(&self, _: Target) -> Connect<'_> {
                Box::pin(async move { Ok((self.0)()) })
            }
        }
        struct Proxy;
        impl ForwardProxy for Proxy {
            fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
                panic!("no request before route validation")
            }
        }
        fn io() -> impl Duplex {
            futures_lite::io::Cursor::new(Vec::<u8>::new())
        }
        fn rejected<T>(result: ConnectResult<T>) {
            let error = result.err().expect("incompatible transport accepted");
            assert_eq!(error.kind(), ErrorKind::Invalid);
            assert!(matches!(error.reason(), ConnectReason::InvalidRoute));
        }

        let http = target("http://example.test/");
        let https = target("https://example.test/");
        let plain = Answer(|| Transport::origin(io(), Protocol::Http1));
        let proxy = Answer(|| Transport::tunnel(io(), Protocol::Http1, Hop::ProxyTls));
        let opaque = Answer(|| Transport::tunnel(io(), Protocol::Http1, Hop::Opaque));
        let tls = Answer(|| Transport::origin_tls(io(), Protocol::Http1, None));
        let forward = Answer(|| Transport::forward(io(), Box::new(Proxy), Hop::Opaque));
        #[cfg(feature = "h2")]
        let h2 = Answer(|| Transport::origin_tls(io(), Protocol::Http2, None));

        for answer in [
            &plain,
            &proxy,
            &opaque,
            &tls,
            &forward,
            #[cfg(feature = "h2")]
            &h2,
        ] {
            run(answer, http.clone()).unwrap();
        }
        for answer in [&plain, &proxy, &forward] {
            rejected(run(answer, https.clone()));
        }
        for answer in [
            &opaque,
            &tls,
            #[cfg(feature = "h2")]
            &h2,
        ] {
            run(answer, https.clone()).unwrap();
        }
        let mut upgrade = http.clone();
        upgrade.requirement = RouteRequirement::Tunnel;
        #[cfg(feature = "h2")]
        rejected(run(&h2, upgrade.clone()));
        rejected(run(&forward, upgrade));
        rejected(future::block_on(http.connect_tunnel(&forward)));
        #[cfg(feature = "h2")]
        rejected(future::block_on(https.clone().connect_tunnel(&h2)));
        let tunnel = future::block_on(https.connect_tunnel(&tls)).unwrap();
        assert_eq!(tunnel.security, Security::Origin(None));
    }

    #[test]
    fn bracketed_ipv6_origin_checks_ip_san_without_sni() {
        use std::net::TcpListener;
        use straumr_tls::tls::{
            AlertDescription, Connection, Error as TlsError, ServerConfig, ServerPolicy,
        };

        // Route both URLs to one local socket so the test needs no IPv6
        // interface and cannot authenticate the dial address by accident.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let own = straumr_test_tls::ServerCertificate::loopback(&["2001:db8::1"]);
        let server = ServerConfig::builder(ServerPolicy::public(), own.identity())
            .build()
            .unwrap();
        let peer = std::thread::spawn(move || {
            let accept = || {
                let socket =
                    straumr_test_support::Peer::accept(&listener, straumr_test_support::patience());
                TlsStream::new(socket, Connection::server(&server))
            };
            assert_eq!(accept().unwrap().connection().peer_server_name(), None);
            let error = accept().unwrap_err();
            assert_eq!(
                error.get_ref().unwrap().downcast_ref::<TlsError>(),
                Some(&TlsError::AlertReceived(AlertDescription::BadCertificate))
            );
        });
        let direct = Direct(TlsPolicy::with_trust(own.trust()));
        let open = |url| {
            let mut request = target(url);
            request.address = Some(address);
            run(&direct, request)
        };
        drop(open("https://[2001:db8::1]/").unwrap());
        let Err(error) = open("https://[2001:db8::2]/") else {
            panic!("wrong IP accepted")
        };
        assert_eq!(error.kind(), ErrorKind::OriginCertificate);
        assert_eq!(Some(error.stage()), Some(ConnectorStage::Tls));
        assert!(std::error::Error::source(&error).unwrap().is::<io::Error>());
        let (owner, cause) = error.tls().unwrap();
        assert_eq!(owner, TlsPeer::Origin);
        let refusal = cause.certificate().unwrap();
        assert_eq!(refusal.alert(), AlertDescription::BadCertificate);
        assert_eq!(
            refusal.reason(),
            &straumr_pki::CertificateReason::NameMismatch
        );
        peer.join().unwrap();
    }

    #[test]
    fn connector_timeout_uses_kind_and_stage_even_with_a_source() {
        let source = || io::Error::from(io::ErrorKind::TimedOut);
        for (error, stage) in [
            (
                ConnectError::timeout(ConnectorStage::Connector, ConnectLimit::Share)
                    .with_source(source()),
                ConnectorStage::Connector,
            ),
            (
                ConnectError::timeout(ConnectorStage::Connector, ConnectLimit::Share)
                    .with_source(source())
                    .at_stage(ConnectorStage::Tls),
                ConnectorStage::Tls,
            ),
        ] {
            let route = FailingConnector(error);
            assert!(matches!(
                run(&route, target("https://example.test")),
                Err(error) if error.kind() == ErrorKind::ConnectTimeout && Some(error.stage()) == Some(stage)
            ));
        }
        let error = ConnectError::new(ConnectReason::Other).with_source(source());
        let route = FailingConnector(error);
        assert!(matches!(
            run(&route, target("https://example.test")),
            Err(error) if error.kind() == ErrorKind::Connect
        ));
    }

    /// The pool gives a failure to all who wait for the dial, and a timeout to the one whose
    /// time it was. An address that was still open might have answered the others.
    #[cfg(feature = "high-level-client")]
    #[test]
    fn a_local_failure_is_shared_only_if_there_was_time_for_every_address() {
        use socket::DialError;
        let local = || DialError::Local(io::ErrorKind::PermissionDenied.into());
        let refused = || DialError::Unreachable(io::ErrorKind::ConnectionRefused.into());
        let clock = straumr_test_support::HandClock::new();
        for (left, error, kind, shared) in [
            (
                Duration::from_secs(1),
                local(),
                ErrorKind::Local(LocalKind::Socket),
                true,
            ),
            (Duration::ZERO, local(), ErrorKind::ConnectTimeout, false),
            (Duration::ZERO, refused(), ErrorKind::Connect, true),
        ] {
            let told = error.diagnostic();
            let mut target = target("http://example.test");
            target.deadline = Cutoff::after(clock.handle(), left);
            let error = Error::from(target.dial_failed(error));
            assert_eq!((error.kind(), error.is_shared()), (kind, shared));
            assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
            assert_eq!(error.diagnostic(), told);
            assert!(std::error::Error::source(&error).unwrap().is::<DialError>());
        }
    }

    /// Without a client around it, too: the target says whose time it is.
    #[test]
    fn the_built_in_connectors_judge_the_deadline_on_its_own_clock() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let short = Duration::from_millis(20);
        let clock = straumr_test_support::HandClock::at(Instant::now() - short * 2);
        let direct = Direct::default();
        for connector in [&Tcp as &dyn Connector, &direct] {
            for (left, open) in [(short, true), (Duration::ZERO, false)] {
                let mut target = target("http://example.test");
                target.address = Some(listener.local_addr().unwrap());
                target.deadline = Cutoff::after(clock.handle(), left);
                let result = future::block_on(connector.connect(target));
                assert_eq!(result.is_ok(), open);
            }
        }
    }

    /// What the driver makes of a connector that does nothing about the deadline, of one
    /// that says where it was once the time is over, and of a stream that comes too late.
    #[cfg(feature = "high-level-client")]
    #[test]
    fn whoever_drives_a_connector_holds_it_to_the_deadline() {
        use straumr_test_support::HandClock;
        const DIAL_TIME: Duration = Duration::from_secs(1);
        #[derive(Clone, Copy)]
        enum Do {
            Hang,
            Say,
            Succeed,
        }
        /// The time passes after it has looked at the clock.
        struct Late(Do, Arc<HandClock>, Arc<std::sync::atomic::AtomicUsize>);
        impl Connector for Late {
            fn connect(&self, target: Target) -> Connect<'_> {
                Box::pin(std::future::poll_fn(move |_| {
                    self.2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let expired = target.deadline.expired();
                    self.1.advance(DIAL_TIME);
                    match self.0 {
                        Do::Succeed => {
                            let io = futures_lite::io::Cursor::new(Vec::new());
                            Poll::Ready(Ok(Transport::origin(io, target.preferred_protocol)))
                        }
                        Do::Say if expired => {
                            let end = target.deadline.end();
                            Poll::Ready(Err(ConnectError::timeout(
                                ConnectorStage::Dial,
                                ConnectLimit::Deadline(end),
                            )))
                        }
                        Do::Hang | Do::Say => Poll::Pending,
                    }
                }))
            }
        }
        for (what, stage, polls) in [
            (Do::Hang, ConnectorStage::Connector, 2),
            (Do::Say, ConnectorStage::Dial, 2),
            (Do::Succeed, ConnectorStage::Connector, 1),
        ] {
            let clock = HandClock::new();
            let polled = Arc::default();
            let late = Late(what, Arc::clone(&clock), Arc::clone(&polled));
            let mut target = target("http://example.test");
            target.deadline = Cutoff::after(clock.handle(), DIAL_TIME);
            let error = run(&late, target).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            assert_eq!(Some(error.stage()), Some(stage));
            assert!(!crate::Error::from(error).is_shared());
            assert_eq!(polled.load(std::sync::atomic::Ordering::SeqCst), polls);
        }
    }

    /// No origin has another scheme than the two, so this is all that a connector can
    /// be asked for and not have.
    #[test]
    fn plain_tcp_refuses_https_before_the_dial() {
        assert!(matches!(
            run(&Tcp, target("https://example.test")),
            Err(error) if error.kind() == ErrorKind::Invalid
                && matches!(error.reason(),ConnectReason::UnsupportedScheme)
        ));
    }

    #[cfg(feature = "high-level-client")]
    #[test]
    fn construction_checks_policy_before_loading_roots() {
        let policy = TlsPolicy::default()
            .with_client_policy(straumr_tls::tls::ClientPolicy::private())
            .unwrap()
            .require_extended_master_secret(false);
        let config = Config {
            connector: Arc::new(Direct(policy)),
            ..Config::default()
        };
        assert_eq!(config.validate().unwrap_err().kind(), ErrorKind::TlsSetup);
        #[cfg(feature = "tokio")]
        assert_eq!(
            Client::try_tokio(config.clone()).err().unwrap().kind(),
            ErrorKind::TlsSetup
        );
        let error = BlockingClient::try_new(config).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::TlsSetup);
    }

    /// The factory fails with what looks like the origin's certificate, from
    /// a connection of its own.
    #[test]
    fn a_policy_that_cannot_be_used_reaches_nobody() {
        use straumr_pki::CertificateReason;
        use straumr_tls::tls::Error as TlsError;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let elsewhere = TlsPolicy::custom(|_, _| {
            let error = TlsError::Certificate(CertificateReason::Expired.into());
            Err(io::Error::new(io::ErrorKind::InvalidData, error))
        });
        let mut request = target("https://example.test/");
        request.address = Some(listener.local_addr().unwrap());
        let error = run(&Direct(elsewhere), request).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::TlsSetup);
        assert_eq!(Some(error.stage()), Some(ConnectorStage::Tls));
        assert_eq!(error.tls(), None);
        let cause = std::error::Error::source(&error).unwrap();
        let TlsSetupError::Factory(cause) = cause.downcast_ref::<TlsSetupError>().unwrap() else {
            panic!()
        };
        assert!(TlsError::of(cause).is_some());
        assert_eq!(
            listener.accept().err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
    }
}
