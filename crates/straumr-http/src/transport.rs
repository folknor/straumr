//! Route and negotiation boundary. A connector is fixed for a pool's lifetime.
use super::*;
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use straumr_tls::tls::HandshakeInfo;

/// A local failure at the transport boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportFailure {
    LookupPending,
    UnexpectedAlpn,
}

impl std::fmt::Display for TransportFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::LookupPending => "host lookup still waiting for a local permit or worker",
            Self::UnexpectedAlpn => "TLS selected a protocol outside the HTTP offer",
        })
    }
}
impl std::error::Error for TransportFailure where Self: Send + Sync + 'static {}

/// The version of HTTP that a connection speaks. What a client asks for is a
/// [`ProtocolPolicy`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Http1,
    Http2,
}

impl Protocol {
    pub(crate) const fn diagnostic(self) -> straumr_diagnostics::HttpProtocol {
        match self {
            Self::Http1 => straumr_diagnostics::HttpProtocol::Http1,
            Self::Http2 => straumr_diagnostics::HttpProtocol::Http2,
        }
    }
    const fn alpn(self) -> &'static [u8] {
        match self {
            Self::Http1 => straumr_tls::ALPN_HTTP_11,
            Self::Http2 => straumr_tls::ALPN_H2,
        }
    }
    fn offers(self) -> &'static [Self] {
        match self {
            Self::Http1 => &[Self::Http1],
            Self::Http2 => &[Self::Http2, Self::Http1],
        }
    }
    fn alpn_offer(self) -> Vec<&'static [u8]> {
        self.offers().iter().copied().map(Self::alpn).collect()
    }
    fn negotiated(self, selection: Option<&[u8]>) -> io::Result<Self> {
        let Some(selected) = selection else {
            return Ok(Self::Http1);
        };
        self.offers()
            .iter()
            .copied()
            .find(|protocol| protocol.alpn() == selected)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, TransportFailure::UnexpectedAlpn)
            })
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
    /// The stream will carry more than HTTP, such as a WebSocket after its
    /// upgrade. A proxy has to tunnel it, so the answer is no
    /// [`TransportRoute::Forward`].
    pub requirement: RouteRequirement,
}
/// URL host views for HTTP, DNS and certificate matching. The wire
/// authority includes IPv6 brackets and the explicit non-default port.
/// Only certificate matching removes the DNS root label.
#[derive(Clone)]
pub struct OriginHost(Arc<Endpoint>);

use straumr_http_core::h2::conn::Scheme;

pub(crate) fn http_scheme(url: &Url) -> Option<Scheme> {
    Scheme::parse(url.scheme())
}

struct Endpoint {
    scheme: Scheme,
    port: u16,
    url: Url,
    authority: straumr_http_core::grammar::OwnedAuthority,
}

/// The part of an origin that failed admission. No URL text is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidOrigin {
    Scheme,
    Credentials,
    Authority,
    Target,
    Url(url::ParseError),
    Identity,
}
impl std::fmt::Display for InvalidOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid HTTP origin ({self:?})")
    }
}
impl std::error::Error for InvalidOrigin {}

impl OriginHost {
    /// Build the connector's URL from an HTTP scheme, a host with optional
    /// port and a path with optional query. Returns an error for invalid parts
    /// or if URL normalization changes the host's identity. The connector
    /// sees a normalized path, so keep the original target for the wire.
    pub fn from_parts(
        scheme: Scheme,
        authority: &str,
        target: &str,
    ) -> std::result::Result<Self, InvalidOrigin> {
        let endpoint = straumr_http_core::Authority::parse(authority)
            .ok_or(InvalidOrigin::Authority)?
            .endpoint();
        if endpoint.empty_port() {
            return Err(InvalidOrigin::Authority);
        }
        let target =
            straumr_http_core::grammar::PathAndQuery::parse(target).ok_or(InvalidOrigin::Target)?;
        // A leading // in the path must never replace the authority.
        // budget: caller: the supplied authority and request target
        let url = Url::parse(&format!(
            "{}://{authority}{}",
            scheme.as_str(),
            target.as_str()
        ))
        .map_err(InvalidOrigin::Url)?;
        let origin = Self::from_url(url)?;
        (endpoint
            .host
            .eq_ignore_ascii_case(&origin.authority().endpoint().host)
            && origin.port() == endpoint.port().unwrap_or(scheme.transport().default_port()))
        .then_some(origin)
        .ok_or(InvalidOrigin::Identity)
    }

    /// Bind the authority to this immutable URL before routing. All sessions
    /// and connector attempts for this hop share the same parsed endpoint.
    /// Returns an error for schemes other than HTTP and HTTPS or invalid hosts.
    pub fn from_url(mut url: Url) -> std::result::Result<Self, InvalidOrigin> {
        Self::sanitize(&mut url)?;
        let scheme = http_scheme(&url).ok_or(InvalidOrigin::Scheme)?;
        let port = url.port().unwrap_or(scheme.transport().default_port());
        let text = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let authority = straumr_http_core::grammar::OwnedAuthority::parse(text.to_owned())
            .ok_or(InvalidOrigin::Authority)?;
        if !authority.view().endpoint().host.is_web_host() {
            return Err(InvalidOrigin::Authority);
        }
        Ok(Self(Arc::new(Endpoint {
            scheme,
            port,
            url,
            authority,
        })))
    }

    pub(crate) fn sanitize(url: &mut Url) -> std::result::Result<(), InvalidOrigin> {
        url.set_fragment(None);
        if !url.username().is_empty() || url.password().is_some() {
            return Err(InvalidOrigin::Credentials);
        }
        Ok(())
    }
    pub fn routing_origin(&self) -> RouteOrigin<'_> {
        RouteOrigin(self)
    }
    pub(crate) fn route_path(&self) -> RoutePath {
        let mut url = self.url().clone();
        url.set_query(None);
        RoutePath(url)
    }

    /// `http` or `https`, as [`Self::from_url`] admits no other.
    pub fn scheme(&self) -> Scheme {
        self.0.scheme
    }
    pub(crate) fn port(&self) -> u16 {
        self.0.port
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

/// The next HTTP/1.1 request goes out once a read of this has found nothing, or what lies
/// there already would pass for its answer. So a `Pending` means that there is nothing. A
/// stream of your own that ends a read for another reason, to give other tasks a turn, does
/// it with `straumr_time::come_again`. The sockets and the TLS of this family do, and a
/// stream that hands each call on to one of them has nothing to add.
///
/// Nor may a `Pending` hide that the peer has ended the connection. An asynchronous
/// [`TlsStream`] does that before TLS 1.3 while its answer finds no room, so each one that
/// you open yourself, also below another, needs [`TlsStream::end_before_answer`]. Those of
/// [`TlsPolicy`] have it. The answer is then on
/// its way when the stream is closed, as the client does with every one that still works.
///
/// For a declared plain stream, a read that fails with a bare `ConnectionReset` or
/// `BrokenPipe` is taken for the end of what the peer sends, as it is from a socket: see
/// [`Error::connection_ended_without_input`]. A stream of your own that repeats a failed write
/// to whoever reads gives that error a payload.
///
/// After a failed write or flush the client goes on reading for a moment, since the answer can
/// still come. A stream whose directions fail apart keeps such a read `Pending`, and one that
/// fails it ends the wait. An asynchronous `TlsStream` that has lost only its output does the
/// former for this client, also one that you open yourself, and also below a stream of yours that
/// hands each read on. A stream
/// that polls another connection in its own `poll_read` does that within
/// `straumr_time::apart`, or a loss there is taken for one of this connection.
/// For a forwarder every accepted byte counts towards proxy authorization.
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
/// The proxy of a connection that carries requests in absolute form, one after the other and all
/// to one origin. Credentials stay outside the origin request.
///
/// It is there for as long as the connection, also while that is idle or is handed on to
/// somebody else. So it holds nothing that other connections wait for: what a request needs of
/// that is with its [`ForwardRequest`].
pub trait ForwardProxy: Send {
    /// For the next request of the connection. A driver asks for it once that request is there
    /// and not before, and only when the [`ForwardExchange`] of the last one has heard its
    /// response or is gone. `origin` has the URL of the request, and `deadline` is what the
    /// request has left of its connect time.
    fn request(&mut self, origin: &OriginHost, deadline: &Cutoff) -> Box<dyn ForwardRequest>;
}
/// One request to a forward proxy, before its head is made.
///
/// It can hold what other connections wait for, such as the turn to try a
/// password. A driver that does not go on with this very request drops it at once, and likewise
/// the [`ForwardExchange`] that comes of it.
pub trait ForwardRequest: Send {
    /// Whether the credentials can be settled now, or have to wait, as for a request on another
    /// connection that tries the same password. A driver calls [`authorize`](Self::authorize)
    /// when this is ready. It goes on with the connection and with the deadline of the request
    /// meanwhile.
    ///
    /// Once ready it stays so. What went wrong is for `authorize` to say.
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let _ = cx;
        Poll::Ready(())
    }
    /// Settles the credentials of the request with this method and absolute-form
    /// target. Digest answers each request on its own.
    ///
    /// If it fails, nothing of this request may be sent. The connection is there for the next.
    /// An implementation that cannot make the credentials it should send says so
    /// with an error: a [`header`](PreparedForward::header) of `None` lets the
    /// request go out without any.
    fn authorize(self: Box<Self>, method: &http::Method, uri: &str) -> Result<PreparedForward>;
}
/// From [`ForwardRequest::authorize`]. Nothing of the request has been sent yet, nor is its
/// head made.
#[must_use = "the request needs this header, and its exchange hears what becomes of it"]
pub struct PreparedForward {
    /// The `Proxy-Authorization` value. `None` if the request is meant to go
    /// without one.
    pub header: Option<HeaderValue>,
    pub exchange: Box<dyn ForwardExchange>,
}
/// One exchange over a forward proxy, from the choice of its credentials to the
/// head of the final response. If the request is given up before that, also because
/// its head cannot be made, it is dropped.
///
/// When it is dropped or hears the response, no write of the head may be under way, nor
/// may one follow: another connection can try the same password from then on. That holds
/// for a buffer or a task of the driver's own too.
pub trait ForwardExchange: Send {
    /// Whether the head may still go out. Asked before each attempt to write a part
    /// of it, also with no credentials in it and after an attempt that took
    /// nothing. The attempt is made at once or not at all. After an error nothing more
    /// may be written, though a part can have gone before.
    fn before_write(&mut self) -> Result<()>;
    /// The head of the final response, with its `Proxy-Authenticate` values in
    /// `challenges`. What is left of the request's head by then may not be sent any
    /// more. After an error the caller does not get the response, and the connection ends.
    ///
    /// `asked` says what of the request's head the response can be an answer to.
    /// [`Dispatch::Sent`]: all of it had gone before the first byte of this response
    /// came. [`Dispatch::NotSent`]: none of it was handed to the transport.
    /// [`Dispatch::MaybeSent`]: anything else. A response to a request that was not
    /// all there says nothing about the credentials in it.
    ///
    /// Gone is what [Duplex] took. What waits in a buffer in front of that has
    /// not gone.
    fn response(
        self: Box<Self>,
        status: straumr_http_core::Status,
        challenges: &[&[u8]],
        asked: Dispatch,
    ) -> Result<()>;
}
/// Whom [Duplex] leads to, and what is spoken there.
pub enum TransportRoute {
    /// To the origin itself, also through a tunnel.
    Origin(Protocol),
    /// To a proxy that forwards. The connection is for requests in absolute form, each
    /// prepared with this. Such a request is always HTTP/1.1.
    ///
    /// Whoever takes the proxy out has to see that the stream is not used for anything
    /// else afterwards. Taking the `Transport` apart by value is the way.
    ///
    /// A connector that puts a stream of its own around the `io` of another's `Transport`
    /// and keeps this may not take bytes there that the stream inside has not taken: how
    /// far the request came decides what an answer says about its credentials.
    Forward(Box<dyn ForwardProxy>),
}
impl TransportRoute {
    pub const fn protocol(&self) -> Protocol {
        match self {
            Self::Origin(protocol) => *protocol,
            Self::Forward(_) => Protocol::Http1,
        }
    }
}
/// The stream below an HTTP connection, before any origin handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hop {
    Plain,
    ProxyTls,
    Opaque,
}

#[derive(Clone, Copy)]
enum Security {
    Hop(Hop),
    Origin(Option<HandshakeInfo>),
}

/// The stream drops before the forwarder releases its authorization turn.
pub struct Transport {
    io: Box<dyn Duplex>,
    route: TransportRoute,
    security: Security,
}

/// Consuming a transport releases its pieces for a driver. These cannot be
/// submitted back to the client as an established transport.
pub struct TransportParts {
    pub io: Box<dyn Duplex>,
    pub route: TransportRoute,
    pub tls_peer: Option<TlsPeer>,
    pub origin_handshake: Option<HandshakeInfo>,
    pub plain: bool,
}
pub type Connect<'a> = Pin<Box<dyn Future<Output = Result<Transport>> + Send + 'a>>;
/// See [`Connector::router`].
pub type Routing<'a> = Pin<Box<dyn Future<Output = Result<Routed>> + Send + 'a>>;

/// Which of several ways to an origin a request goes. Two requests can share a connection if
/// the ids of their routes are clones of one.
///
/// A connector that finds the same way again gives a clone of the id that it gave before, for
/// as long as there is one: a client keeps those of its connections. It finds them again by a
/// [`WeakRouteId`], which does not keep them.
#[derive(Clone, Debug, Default)]
pub struct RouteId(Arc<RouteLifetime>);

#[derive(Default)]
struct RouteLifetime {
    _owner: Option<Box<dyn Send + Sync>>,
}
impl std::fmt::Debug for RouteLifetime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RouteLifetime")
    }
}
impl RouteId {
    /// Of a way like no other.
    pub fn new() -> Self {
        Self::default()
    }
    /// Keep the connector's route description alive while any clone of this id exists.
    pub fn holding(owner: impl Send + Sync + 'static) -> Self {
        Self(Arc::new(RouteLifetime {
            _owner: Some(Box::new(owner)),
        }))
    }
    pub fn downgrade(&self) -> WeakRouteId {
        WeakRouteId(Arc::downgrade(&self.0))
    }
}
impl PartialEq for RouteId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for RouteId {}
impl std::hash::Hash for RouteId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        Arc::as_ptr(&self.0).hash(state);
    }
}
#[derive(Clone, Debug)]
pub struct WeakRouteId(std::sync::Weak<RouteLifetime>);
impl WeakRouteId {
    /// The id, if anybody still has it.
    pub fn upgrade(&self) -> Option<RouteId> {
        self.0.upgrade().map(RouteId)
    }
}

/// Only the scheme, host and port can determine whether routing applies.
#[derive(Clone, Copy)]
pub struct RouteOrigin<'a>(&'a OriginHost);
impl RouteOrigin<'_> {
    pub fn url(self) -> Url {
        let mut url = self.0.url().clone();
        url.set_query(None);
        url.set_path("/");
        url
    }
}

/// The exact lookup view retained by the pool, without a query or fragment.
pub struct RoutePath(Url);
impl RoutePath {
    pub fn url(&self) -> &Url {
        &self.0
    }
}

/// Resolve an uncached path to a dial bound to its route identity.
pub trait Router: Send + Sync {
    fn route<'a>(&'a self, path: &'a RoutePath, deadline: &'a Cutoff) -> Routing<'a>;
}

/// A selected route can only dial, never initiate another lookup.
#[derive(Clone)]
pub struct Routed {
    pub(crate) route: RouteId,
    pub(crate) connector: Arc<dyn Connector>,
}
struct Selected(Arc<dyn Connector>);
impl Connector for Selected {
    fn connect(&self, target: Target) -> Connect<'_> {
        self.0.connect(target)
    }
}
impl Routed {
    pub fn new(route: RouteId, connector: Arc<dyn Connector>) -> Self {
        Self {
            route,
            connector: Arc::new(Selected(connector)),
        }
    }
    /// Apply a connector's stream adapter without changing the route identity.
    pub fn wrap(self, wrap: impl FnOnce(Arc<dyn Connector>) -> Arc<dyn Connector>) -> Self {
        Self::new(self.route, wrap(self.connector))
    }
}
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
    fn check(&self) -> Result<()> {
        Ok(())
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
    /// is then a timeout in [`ConnectStage::Connector`]. One that wants to report which
    /// step ran out of time asks the deadline before each step and ends by itself. It
    /// still can when the deadline is seen to have passed: it is polled once more after
    /// that. Nothing new may begin then, nor in a first poll that comes too late.
    ///
    /// A timeout of a limit that the connector has itself says so with
    /// [`Error::of_own_limit`], and one that used up the target's deadline with
    /// [`Error::of_deadline`].
    fn connect(&self, target: Target) -> Connect<'_>;
}

/// Plain TCP only.
pub struct Tcp;
impl Connector for Tcp {
    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let OriginPlan::Plain(protocol) = target.plan() else {
                return Err(Error::invalid(InvalidRequest::Scheme));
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
    fn check(&self) -> Result<()> {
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
    pub fn new(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Ok(Self {
            address: socket::unix_address(path.as_ref()).map_err(Error::invalid)?,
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
    fn check(&self) -> Result<()> {
        check_policy(&self.tls)
    }

    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let session = target.session(&self.tls).await?;
            let dial = async {
                socket::connect_unix(&self.address, target.driver)
                    .await
                    .map_err(|e| Error::from_dial(ConnectStage::Dial, e))
            };
            let io = target.phase(ConnectStage::Dial, dial).await?;
            target.start(session, io).await
        })
    }
}
impl Transport {
    /// A plain origin stream. Custom streams must follow the [Duplex] contract.
    pub fn origin(io: impl Duplex + 'static, protocol: Protocol) -> Self {
        Self::tunnel(io, protocol, Hop::Plain)
    }
    /// A fixed protocol over the indicated underlying stream.
    pub fn tunnel(io: impl Duplex + 'static, protocol: Protocol, hop: Hop) -> Self {
        Self {
            io: Box::new(io),
            route: TransportRoute::Origin(protocol),
            security: Security::Hop(hop),
        }
    }
    /// An authenticated origin stream with its negotiated protocol.
    pub fn origin_tls(
        io: impl Duplex + 'static,
        protocol: Protocol,
        handshake: Option<HandshakeInfo>,
    ) -> Self {
        Self {
            io: Box::new(io),
            route: TransportRoute::Origin(protocol),
            security: Security::Origin(handshake),
        }
    }
    /// A forwarding stream cannot carry an origin handshake.
    pub fn forward(io: impl Duplex + 'static, proxy: Box<dyn ForwardProxy>, hop: Hop) -> Self {
        Self {
            io: Box::new(io),
            route: TransportRoute::Forward(proxy),
            security: Security::Hop(hop),
        }
    }
    /// Preserve the route, byte acceptance and TLS attribution when wrapping I/O.
    pub fn wrap<S: Duplex + 'static>(self, wrap: impl FnOnce(Box<dyn Duplex>) -> S) -> Self {
        Self {
            io: Box::new(wrap(self.io)),
            ..self
        }
    }
    pub fn protocol(&self) -> Protocol {
        self.route.protocol()
    }
    pub fn tls_peer(&self) -> Option<TlsPeer> {
        match self.security {
            Security::Origin(_) => Some(TlsPeer::Origin),
            Security::Hop(Hop::ProxyTls) => Some(TlsPeer::Proxy),
            Security::Hop(Hop::Plain | Hop::Opaque) => None,
        }
    }
    pub fn origin_handshake(&self) -> Option<HandshakeInfo> {
        match self.security {
            Security::Origin(info) => info,
            Security::Hop(_) => None,
        }
    }
    pub fn into_parts(self) -> TransportParts {
        TransportParts {
            tls_peer: self.tls_peer(),
            origin_handshake: self.origin_handshake(),
            plain: matches!(self.security, Security::Hop(Hop::Plain)),
            io: self.io,
            route: self.route,
        }
    }
}
// A worker can start after the timer fires, even after cancellation.
// Attribute the wait to what was happening while there was time left.
fn lookup_wait(end: Cutoff) -> (socket::DialWaitObserver, impl Fn() -> bool) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let local = Arc::new(AtomicBool::new(false));
    let state = Arc::clone(&local);
    let observer = socket::DialWaitObserver::new(move |wait| {
        if !end.expired() {
            state.store(matches!(wait, socket::DialWait::Local), Ordering::Release);
        }
    });
    (observer, move || local.load(Ordering::Acquire))
}

impl Target {
    /// Has `connector` open a connection, and gives up at the deadline whatever the
    /// connector does about that. A stream that comes too late is a timeout as well.
    ///
    /// The diagnostics hear of a connection with an
    /// [`origin_handshake`](Transport::origin_handshake) here, so a connector around another one
    /// does not call this: see [`Connector`].
    pub async fn connect(self, connector: &dyn Connector) -> Result<Transport> {
        let deadline = self.deadline.clone();
        let connection = self.context.connection();
        let transport = held_to(&deadline, connector.connect(self)).await?;
        if let Some(info) = transport.origin_handshake() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::HttpTlsEstablished {
                connection,
                handshake: info.diagnostic(),
            });
        }
        Ok(transport)
    }

    async fn dial(&self) -> Result<socket::Socket> {
        let list = match self.address {
            Some(addr) => vec![addr],
            None => {
                let stage = ConnectStage::Resolve;
                let (observer, local) = lookup_wait(self.deadline.clone());
                let (host, port) = (self.origin.dial_host(), self.origin.port());
                self.context
                    .resolve_until(host, port, &self.deadline, &observer)
                    .await
                    .map_err(|error| {
                        if matches!(error, socket::DialError::Expired) && local() {
                            let cause = io::Error::new(
                                io::ErrorKind::TimedOut,
                                TransportFailure::LookupPending,
                            );
                            Error::with_source(
                                ErrorKind::ConnectTimeout,
                                socket::DialError::Local(cause),
                            )
                            .at_stage(stage)
                            .of_deadline(self.deadline.end())
                        } else {
                            Error::from_dial(stage, error).of_deadline(self.deadline.end())
                        }
                    })?
            }
        };
        let stage = ConnectStage::Dial;
        let observer = socket::DialWaitObserver::default();
        self.context
            .dial(list, self.driver, &self.deadline, &observer)
            .await
            .map_err(|cause| {
                let error =
                    if matches!(cause, socket::DialError::Local(_)) && self.deadline.expired() {
                        Error::with_source(ErrorKind::ConnectTimeout, cause).at_stage(stage)
                    } else {
                        Error::from_dial(stage, cause)
                    };
                error.of_deadline(self.deadline.end())
            })
    }

    async fn phase<T>(
        &self,
        stage: ConnectStage,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let work = async { work.await.map_err(|e| e.at_stage(stage)) };
        self.deadline
            .race(work, Error::timeout(stage, self.deadline.end()))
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

    async fn session(&self, policy: &TlsPolicy) -> Result<OriginSession> {
        match self.plan() {
            OriginPlan::Plain(protocol) => Ok(OriginSession::Plain(protocol)),
            OriginPlan::Tls(offer) => {
                self.phase(ConnectStage::Tls, async {
                    offer
                        .prepare(policy)
                        .await
                        .map(OriginSession::Tls)
                        .map_err(|e| Error::with_source(ErrorKind::TlsSetup, e))
                })
                .await
            }
        }
    }
    async fn start(&self, session: OriginSession, io: impl Duplex + 'static) -> Result<Transport> {
        match session {
            OriginSession::Plain(protocol) => Ok(Transport::origin(io, protocol)),
            OriginSession::Tls(session) => {
                self.phase(ConnectStage::Tls, async {
                    session
                        .open(io)
                        .await
                        .map_err(|e| Error::from_tls(TlsPeer::Origin, e))
                })
                .await
            }
        }
    }
}
fn check_policy(policy: &TlsPolicy) -> Result<()> {
    policy
        .check()
        .map_err(|e| Error::with_source(ErrorKind::TlsSetup, e))
}

/// What a connector works on, until the deadline.
pub(crate) async fn held_to<T>(
    deadline: &Cutoff,
    mut work: Pin<Box<dyn Future<Output = Result<T>> + Send + '_>>,
) -> Result<T> {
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
        Some(Err(error)) => Err(error.connector_failure()),
        Some(Ok(done)) if !deadline.expired() => Ok(done),
        _ => Err(Error::timeout(ConnectStage::Connector, deadline.end())),
    }
}

pub enum OriginPlan {
    Plain(Protocol),
    Tls(TlsOffer),
}
pub struct TlsOffer {
    origin: OriginHost,
    preferred: Protocol,
}
impl TlsOffer {
    /// Validate settings and construct the client before dialling.
    pub async fn prepare(self, policy: &TlsPolicy) -> io::Result<Negotiation> {
        let offer = self.preferred.alpn_offer();
        let session = policy.client(self.origin.tls_name(), &offer).await?;
        Ok(Negotiation {
            session: Box::new(session),
            preferred: self.preferred,
        })
    }
}
pub enum OriginSession {
    Plain(Protocol),
    Tls(Negotiation),
}
pub struct Negotiation {
    session: Box<TlsSession>,
    preferred: Protocol,
}
impl Negotiation {
    /// Run the origin handshake. The result owns the negotiated protocol and identity.
    pub async fn open(self, io: impl Duplex + 'static) -> io::Result<Transport> {
        let tls = self.session.open(io).await?;
        let protocol = self.preferred.negotiated(tls.protocol())?;
        let info = tls.connection().handshake_info();
        Ok(Transport::origin_tls(tls, protocol, info))
    }
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use crate::*;
    use futures_lite::future;
    use std::{sync::Arc, task::Poll};
    #[test]
    fn worker_start_after_expiration_cannot_erase_local_wait() {
        use socket::DialWait;
        for late in [false, true] {
            let clock = straumr_test_support::HandClock::new();
            let limit = std::time::Duration::from_secs(1);
            let (observer, local) = super::lookup_wait(Cutoff::after(clock.handle(), limit));
            observer.on(DialWait::Local);
            if late {
                clock.advance(limit);
            }
            observer.on(DialWait::Resolver);
            assert_eq!(local(), late);
        }
    }

    #[test]
    fn origin_parts_keep_the_authority_separate_from_the_target() {
        use straumr_http_core::h2::conn::Scheme;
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
        use straumr_http_core::h2::conn::Scheme;
        for (scheme, default) in [(Scheme::Http, 80), (Scheme::Https, 443)] {
            for host in ["example.test", "[::1]"] {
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
            assert!(OriginHost::from_url(Url::parse(url).unwrap()).is_none());
        }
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
            let e = protocol.negotiated(Some(b"h3")).unwrap_err();
            assert_eq!(
                e.get_ref().unwrap().downcast_ref::<TransportFailure>(),
                Some(&TransportFailure::UnexpectedAlpn)
            );
            assert!(format!("{:?}", crate::SafeDebug(&e)).contains("UnexpectedAlpn"));
        }
        assert!(Protocol::Http1.negotiated(Some(b"h2")).is_err());
        assert_eq!(
            Protocol::Http2.offers(),
            &[Protocol::Http2, Protocol::Http1]
        );
    }

    fn run(connector: &dyn Connector, target: Target) -> Result<Transport> {
        future::block_on(target.connect(connector))
    }

    struct FailingConnector(Error);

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
        for hop in [Hop::Plain, Hop::Opaque, Hop::ProxyTls] {
            let transport = Transport::tunnel(
                futures_lite::io::Cursor::new(Vec::<u8>::new()),
                Protocol::Http2,
                hop,
            )
            .wrap(|io| io);
            assert_eq!(transport.protocol(), Protocol::Http2);
            assert_eq!(
                transport.tls_peer(),
                (hop == Hop::ProxyTls).then_some(TlsPeer::Proxy)
            );
            assert!(transport.origin_handshake().is_none());
            assert_eq!(transport.into_parts().plain, hop == Hop::Plain);
        }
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
        assert_eq!(error.connect_stage(), Some(ConnectStage::Tls));
        assert!(std::error::Error::source(&error).unwrap().is::<io::Error>());
        let (owner, cause) = error.tls().unwrap();
        assert_eq!(owner, TlsPeer::Origin);
        let refusal = cause.certificate().unwrap();
        assert_eq!(refusal.alert(), AlertDescription::BadCertificate);
        assert_eq!(
            refusal.reason(),
            &straumr_tls::tls::CertificateReason::NameMismatch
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
                Error::with_source(ErrorKind::ConnectTimeout, source()).at_stage(ConnectStage::Tls),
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
                            Poll::Ready(Err(Error::timeout(ConnectStage::Dial, end)))
                        }
                        Do::Hang | Do::Say => Poll::Pending,
                    }
                }))
            }
        }
        for (what, stage, polls) in [
            (Do::Hang, ConnectStage::Connector, 2),
            (Do::Say, ConnectStage::Dial, 2),
            (Do::Succeed, ConnectStage::Connector, 1),
        ] {
            let clock = HandClock::new();
            let polled = Arc::default();
            let late = Late(what, Arc::clone(&clock), Arc::clone(&polled));
            let mut target = target("http://example.test");
            target.deadline = Cutoff::after(clock.handle(), DIAL_TIME);
            let error = run(&late, target).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            assert_eq!(error.connect_stage(), Some(stage));
            assert!(!error.is_shared());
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
                && std::error::Error::source(&error).unwrap().is::<InvalidRequest>()
        ));
    }

    #[test]
    fn construction_checks_policy_without_calling_the_factory() {
        let policy = TlsPolicy::custom(|_, _| panic!("no target yet"))
            .with_client_policy(Default::default());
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
        use straumr_tls::tls::{CertificateReason, Error as TlsError};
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
        assert_eq!(error.connect_stage(), Some(ConnectStage::Tls));
        assert_eq!(error.tls(), None);
        let cause = std::error::Error::source(&error).unwrap();
        let cause = cause.downcast_ref::<io::Error>().unwrap();
        assert!(TlsError::of(cause).is_some());
        assert_eq!(
            listener.accept().err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
    }
}
