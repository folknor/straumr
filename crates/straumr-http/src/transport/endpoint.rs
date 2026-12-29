//! Immutable origin identities and the narrower inputs used for route lookup.
use super::*;
/// URL host views for HTTP, DNS and certificate matching. The wire
/// authority includes IPv6 brackets and the explicit non-default port.
/// Only certificate matching removes the DNS root label.
#[derive(Clone)]
pub struct OriginHost(Arc<Endpoint>);

use straumr_http_core::Scheme;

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
impl std::error::Error for InvalidOrigin where Self: Send + Sync + 'static {}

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
    /// Returns an error for schemes other than HTTP and HTTPS or invalid hosts, including port zero.
    pub fn from_url(mut url: Url) -> std::result::Result<Self, InvalidOrigin> {
        Self::sanitize(&mut url)?;
        let scheme = http_scheme(&url).ok_or(InvalidOrigin::Scheme)?;
        let port = url.port().unwrap_or(scheme.transport().default_port());
        let text = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let authority = straumr_http_core::grammar::OwnedAuthority::parse(text.to_owned())
            .ok_or(InvalidOrigin::Authority)?;
        if port == 0 || !authority.view().endpoint().host.is_web_host() {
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
    #[cfg(feature = "high-level-client")]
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
    fn allows_loopback_bypass(&self) -> bool {
        self.0.allows_loopback_bypass()
    }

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
