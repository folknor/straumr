//! Immutable origin identities and the narrower inputs used for route lookup.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// URL host views for HTTP, DNS and certificate matching. The wire
/// authority includes IPv6 brackets and the explicit non-default port.
/// Only certificate matching removes the DNS root label.
#[derive(Clone)]
pub struct OriginHost(Arc<Endpoint>);

use straumr_http_core::{Scheme, grammar::WebAuthority};

// The URL owns the spelling. Neither a retry nor a protocol change can
// separate it from the authority and path parsed out of that same buffer.
self_cell::self_cell! {
    struct Endpoint {
        owner: Url,
        #[covariant]
        dependent: Parts,
    }
}

struct Parts<'a> {
    scheme: Scheme,
    authority: WebAuthority<&'a str>,
    target: straumr_http_core::OriginForm<'a>,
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
impl std::error::Error for InvalidOrigin
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidOrigin {}

impl OriginHost {
    /// Build the connector's URL from an HTTP scheme, an authority and a path with
    /// optional query. Returns an error for an invalid path, and if the URL standard
    /// refuses the host, as it does `xn--a`, or makes another one of it. The connector
    /// sees a normalized path, so keep the original target for the wire.
    pub fn from_parts(
        scheme: Scheme,
        authority: WebAuthority<&str>,
        target: &str,
    ) -> std::result::Result<Self, InvalidOrigin> {
        let target =
            straumr_http_core::grammar::PathAndQuery::parse(target).ok_or(InvalidOrigin::Target)?;
        // A leading // in the path must never replace the authority.
        // budget: caller: the supplied authority and request target
        let url = Url::parse(&format!(
            "{}://{}{}",
            scheme.as_str(),
            authority.as_str(),
            target.as_str()
        ))
        .map_err(InvalidOrigin::Url)?;
        let origin = Self::from_url(url)?;
        (authority
            .host()
            .eq_ignore_ascii_case(&origin.authority().host())
            && origin.port()
                == authority
                    .port()
                    .unwrap_or(scheme.transport().default_port()))
        .then_some(origin)
        .ok_or(InvalidOrigin::Identity)
    }

    /// Bind the authority to this immutable URL before routing. All sessions
    /// and connector attempts for this hop share the same parsed endpoint.
    /// Returns an error for schemes other than HTTP and HTTPS or invalid hosts, including port zero.
    pub fn from_url(mut url: Url) -> std::result::Result<Self, InvalidOrigin> {
        url.set_fragment(None);
        Endpoint::try_new(url, |url| {
            let scheme = Scheme::parse(url.scheme()).ok_or(InvalidOrigin::Scheme)?;
            let target = straumr_http_core::OriginForm::parse(
                &url[url::Position::BeforePath..url::Position::AfterQuery],
            )
            .ok_or(InvalidOrigin::Target)?;
            if !url.username().is_empty() || url.password().is_some() {
                return Err(InvalidOrigin::Credentials);
            }
            let text = &url[url::Position::BeforeHost..url::Position::AfterPort];
            let authority = WebAuthority::parse(text).ok_or(InvalidOrigin::Authority)?;
            Ok(Parts {
                scheme,
                authority,
                target,
            })
        })
        .map(|endpoint| Self(Arc::new(endpoint)))
    }

    pub fn target(&self) -> straumr_http_core::OriginForm<'_> {
        self.0.borrow_dependent().target
    }
    pub fn host_str(&self) -> &str {
        self.authority().host_str()
    }
    pub fn routing_origin(&self) -> RouteOrigin<'_> {
        RouteOrigin(self)
    }
    pub fn route_path(&self) -> RoutePath<'_> {
        RoutePath(self)
    }

    /// `http` or `https`, as [`Self::from_url`] admits no other.
    pub fn scheme(&self) -> Scheme {
        self.0.borrow_dependent().scheme
    }
    pub fn port(&self) -> u16 {
        self.authority()
            .port()
            .unwrap_or(self.scheme().transport().default_port())
    }
    pub fn url(&self) -> &Url {
        self.0.borrow_owner()
    }
    pub fn authority(&self) -> WebAuthority<&str> {
        self.0.borrow_dependent().authority
    }
    pub fn dial_host(&self) -> &str {
        self.authority().bare_host()
    }
    pub fn tls_name(&self) -> &str {
        let name = self.dial_host();
        name.strip_suffix('.').unwrap_or(name)
    }
    pub fn loopback(&self) -> Option<straumr_http_core::grammar::Loopback> {
        self.authority()
            .host()
            .map_name(|_| self.dial_host())
            .loopback()
    }
}

/// See [`Router::route`].
pub type Routing<'a> = Pin<Box<dyn Future<Output = ConnectResult<Routed>> + Send + 'a>>;

/// Which of several ways to an origin a request goes. Two requests can share a connection if
/// the ids of their routes are clones of one.
///
/// A connector that finds the same way again gives a clone of the id that it gave before, for
/// as long as there is one: a client keeps those of its connections. It finds them again by a
/// [`WeakRouteId`], which does not keep them.
#[derive(Clone)]
pub struct RouteId(straumr_base::panics::Contained<Arc<RouteLifetime>>);

impl Default for RouteId {
    fn default() -> Self {
        Self(straumr_base::panics::Contained::new(Arc::default()))
    }
}
impl std::fmt::Debug for RouteId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RouteId")
    }
}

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
        Self(straumr_base::panics::Contained::new(Arc::new(
            RouteLifetime {
                _owner: Some(Box::new(owner)),
            },
        )))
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
        self.0
            .upgrade()
            .map(straumr_base::panics::Contained::new)
            .map(RouteId)
    }
}

/// Only the scheme, host and port can determine whether routing applies.
#[derive(Clone, Copy)]
pub struct RouteOrigin<'a>(&'a OriginHost);
impl<'a> RouteOrigin<'a> {
    pub fn scheme(self) -> Scheme {
        self.0.scheme()
    }
    /// Includes brackets for IPv6.
    pub fn host_str(self) -> &'a str {
        self.0.host_str()
    }
    pub fn port(self) -> u16 {
        self.0.port()
    }
    pub fn url(self) -> Url {
        let mut url = self.0.url().clone();
        url.set_query(None);
        url.set_path("/");
        url
    }
}

/// The exact lookup view retained by the pool, without a query or fragment.
#[derive(Clone, Copy)]
pub struct RoutePath<'a>(&'a OriginHost);
impl<'a> RoutePath<'a> {
    pub fn origin(self) -> RouteOrigin<'a> {
        self.0.routing_origin()
    }
    pub fn path(self) -> &'a str {
        self.0.url().path()
    }
    pub fn url(self) -> Url {
        let mut url = self.0.url().clone();
        url.set_query(None);
        url
    }
}

/// Resolve an uncached path to a dial bound to its route identity.
pub trait Router: Send + Sync {
    fn route<'a>(&'a self, path: RoutePath<'a>, deadline: &'a Cutoff) -> Routing<'a>;
}

/// Counts the times at which the network became another one, or all that a [`Router`] has answered
/// became void for another reason. A client remembers the answers for the paths of recent requests,
/// and asks again for each path once this has [advanced](Self::advance). A request from after that
/// shares no dial from before it, nor the failure of one. Clones have the count in common.
///
/// A router whose answers hold for good has one that it never advances.
#[derive(Clone, Debug, Default)]
pub struct RouteChanges(Arc<AtomicU64>);
impl RouteChanges {
    pub fn new() -> Self {
        Self::default()
    }
    /// All answers to questions from before this call are void. Connections that are open stay,
    /// for whichever path is found to go their way. Dials under way go on for the requests that
    /// were there.
    pub fn advance(&self) {
        self.0.fetch_add(1, SeqCst);
    }
    /// How often this has advanced. Whoever keeps something else by it can compare two of them.
    pub fn count(&self) -> u64 {
        self.0.load(SeqCst)
    }
    /// For whoever keeps answers, and has no say in when they are void.
    pub fn watch(&self) -> RouteWatch<'_> {
        RouteWatch(self)
    }
}

/// [`RouteChanges`] to look at. Only the connector can have them advance, since more may have to
/// happen with that than a count.
#[derive(Clone, Copy, Debug)]
pub struct RouteWatch<'a>(&'a RouteChanges);
impl RouteWatch<'_> {
    /// For a question that is asked from now on. To be taken before the answer is looked for.
    pub fn epoch(self) -> RouteEpoch {
        RouteEpoch {
            changes: self.0.clone(),
            count: self.0.count(),
        }
    }
}

/// When a question was asked or work began, by the [`RouteChanges`] of the connector. Two of them are
/// equal if they are of clones of one and it has not advanced in between.
#[derive(Clone, Debug)]
pub struct RouteEpoch {
    changes: RouteChanges,
    count: u64,
}
impl RouteEpoch {
    /// Whether the answer is good for later requests.
    pub fn holds(&self) -> bool {
        self.count == self.changes.count()
    }
    /// That of now, by the same changes.
    pub fn renewed(&self) -> Self {
        self.changes.watch().epoch()
    }
    /// Whether what began in this one is good for whoever came in `other`, since it is no earlier
    /// one. Of two that are of different changes that is not known, and the answer is no.
    pub fn covers(&self, other: &Self) -> bool {
        self.count >= other.count && Arc::ptr_eq(&self.changes.0, &other.changes.0)
    }
}
impl PartialEq for RouteEpoch {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && Arc::ptr_eq(&self.changes.0, &other.changes.0)
    }
}
impl Eq for RouteEpoch {}

/// What says that the network is another one, and who finds the ways to an origin if they depend on
/// the path. See [`Connector::routes`].
///
/// Remembered answers and dials go by the changes alone. So a connector that gives clones of one
/// [`RouteChanges`] for an origin again and again promises that as long as it has not advanced, what
/// any of the routers beside it has answered is good for all of them.
///
/// The connector keeps the changes. With new ones for each request no answer would be remembered
/// and no dial shared.
#[derive(Clone, Copy)]
pub struct RouteSource<'a> {
    router: Option<&'a dyn Router>,
    changes: &'a RouteChanges,
}
impl<'a> RouteSource<'a> {
    /// All paths of the origin go one way.
    pub fn of_origin(changes: &'a RouteChanges) -> Self {
        Self {
            router: None,
            changes,
        }
    }
    /// The router is asked about each path.
    pub fn by_path(router: &'a dyn Router, changes: &'a RouteChanges) -> Self {
        Self {
            router: Some(router),
            changes,
        }
    }
    /// For a connector around another one: `outer` in place of the router, whose answers become void
    /// along with those of the one that it asks. Where there is no router there will be none.
    pub fn around(self, outer: &'a dyn Router) -> Self {
        Self {
            router: self.router.map(|_| outer),
            ..self
        }
    }
    pub fn router(self) -> Option<&'a dyn Router> {
        self.router
    }
    pub fn changes(self) -> RouteWatch<'a> {
        self.changes.watch()
    }
}

/// A selected route can only dial, never initiate another lookup.
#[derive(Clone)]
pub struct Routed {
    route: RouteId,
    connector: straumr_base::Shared<dyn Connector>,
}
struct Selected(straumr_base::Shared<dyn Connector>);
impl Connector for Selected {
    fn allows_loopback_bypass(&self) -> bool {
        self.0.allows_loopback_bypass()
    }

    fn connect(&self, target: Target) -> Connect<'_> {
        self.0.connect(target)
    }
}
impl Routed {
    pub fn into_parts(self) -> (RouteId, straumr_base::Shared<dyn Connector>) {
        (self.route, self.connector)
    }
    // shared: Take the reference into Shared on entry.
    pub fn new(route: RouteId, connector: Arc<dyn Connector>) -> Self {
        let selected = Selected(straumr_base::Shared::new(connector));
        Self {
            route,
            connector: straumr_base::Shared::new(Arc::new(selected)),
        }
    }
    /// Apply a connector's stream adapter without changing the route identity.
    pub fn wrap(
        self,
        // shared: The returned connector goes straight to Self::new.
        wrap: impl FnOnce(straumr_base::Shared<dyn Connector>) -> Arc<dyn Connector>,
    ) -> Self {
        Self::new(self.route, wrap(self.connector))
    }
}

#[cfg(test)]
mod target_tests {
    use super::*;
    #[test]
    fn origin_parts_keep_the_authority_separate_from_the_target() {
        use straumr_http_core::{Scheme, grammar::WebAuthority};
        let of = |authority, target| {
            let authority = WebAuthority::parse(authority).unwrap();
            OriginHost::from_parts(Scheme::Https, authority, target)
        };
        for (authority, target) in [
            ("host", "*"),
            ("host", "/#fragment"),
            ("host", "/%xy"),
            ("xn--a", "/"),
        ] {
            assert!(of(authority, target).is_err());
        }
        let origin = of("A.test:8443", "//b.test/?q").unwrap();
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
        use straumr_http_core::{Scheme, grammar::WebAuthority};
        for (scheme, default) in [(Scheme::Http, 80), (Scheme::Https, 443)] {
            for host in ["example.test", "[::1]"] {
                let zero = format!("{host}:0");
                assert_eq!(WebAuthority::parse(&zero), None);
                let url = Url::parse(&format!("{}://{zero}/", scheme.as_str())).unwrap();
                assert!(OriginHost::from_url(url).is_err());
                for port in [None, Some(default), Some(4444)] {
                    let authority = port.map_or_else(|| host.to_owned(), |p| format!("{host}:{p}"));
                    let url = Url::parse(&format!("{}://{authority}/", scheme.as_str())).unwrap();
                    assert_eq!(url.port_or_known_default(), Some(port.unwrap_or(default)));
                    for origin in [
                        OriginHost::from_parts(
                            scheme,
                            WebAuthority::parse(&authority).unwrap(),
                            "/",
                        ),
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
    fn an_epoch_covers_its_own_and_earlier_ones_of_the_same_changes() {
        let changes = RouteChanges::new();
        let early = changes.watch().epoch();
        assert!(early.covers(&early.renewed()));
        changes.advance();
        let late = early.renewed();
        assert!(late.covers(&early) && !early.covers(&late));
        assert!(late.holds() && !early.holds());
        let other = RouteChanges::new().watch().epoch();
        assert!(!late.covers(&other) && !other.covers(&early));
    }

    #[test]
    fn a_source_has_a_router_around_another_one_alone() {
        struct Nowhere(u8);
        impl Router for Nowhere {
            fn route<'a>(&'a self, _: RoutePath<'a>, _: &'a Cutoff) -> Routing<'a> {
                unreachable!("nobody asks")
            }
        }
        let changes = RouteChanges::new();
        let [inner, outer] = [1, 2].map(Nowhere);
        assert_ne!(inner.0, outer.0);
        let plain = RouteSource::of_origin(&changes).around(&outer);
        assert!(plain.router().is_none());
        let routed = RouteSource::by_path(&inner, &changes).around(&outer);
        assert!(std::ptr::addr_eq(routed.router().unwrap(), &outer));
        assert!(routed.changes().epoch() == changes.watch().epoch());
    }

    #[test]
    fn target_belongs_to_the_sanitized_url() {
        for bad in ["https://example.test/%zz", "http://example.test/?x=%"] {
            assert!(matches!(
                OriginHost::from_url(Url::parse(bad).unwrap()),
                Err(InvalidOrigin::Target)
            ));
        }
        let origin = OriginHost::from_url(
            Url::parse("https://example.test/a/../%20?q=%23#private").unwrap(),
        )
        .unwrap();
        assert_eq!(origin.target().as_str(), "/%20?q=%23");
        assert_eq!(origin.url().fragment(), None);
    }
}
