//! Routing and authentication for the HTTP client.
use crate::{
    ConnectError, ConnectStep, DialStep, Error, ProxyConnector, Target, TimeLimit, TlsPolicy,
    connector::network::Means,
    connector::{Opened, Plan},
    forward::{
        Mode, Watched,
        adapter::{Call, Forwarding},
    },
    locks::WaysLock,
    proxy::Route,
    unclaimed::Unclaimed,
};
use straumr_diagnostics::{Event, ProxyOriginTlsFailure, ProxyRoute, TlsCause, report};
use straumr_http::{
    Connect, ConnectStage, Connector, Duplex, Error as HttpError, ErrorKind, LocalKind,
    Negotiation, OriginPlan, OriginSession, RouteId, Routed, Routing, TlsPeer, Transport,
    WeakRouteId,
};
use straumr_time::Cutoff;
use straumr_time::Deadline;
use straumr_tls::failure_cause;

use std::{sync::Arc, time::Duration};

/// A [`ProxyConnector`] for the HTTP client and the WebSocket dialer. CONNECT by default.
/// Opt into absolute form with [Self::forward_http].
///
/// Like that one, make it once and share it between clients and between reconnects, since
/// it is what remembers refused logins and proxies that are down. Clones have the memory
/// in common.
#[derive(Debug, Clone)]
pub struct HttpConnector {
    routes: ProxyConnector,
    forward: bool,
    refusals: bool,
    ways: Ways,
}
/// The lists of routes that the script gave for requests, each with an id for as long as a
/// client keeps that. All connections that were opened over the same list are good for the same
/// requests: whichever of the routes one has got, another request could have got that too.
#[derive(Clone)]
struct Ways(Arc<WaysLock<Vec<KnownList>>>);
type KnownList = (WeakRouteId, std::sync::Weak<[Route]>);
impl std::fmt::Debug for Ways {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ways")
    }
}
impl Ways {
    fn of(&self, routes: Vec<Route>) -> (RouteId, Arc<[Route]>) {
        let mut ways = self.0.lock();
        let mut found = None;
        ways.retain(|(id, known)| {
            let Some(id) = id.upgrade() else { return false };
            if let Some(list) = known.upgrade().filter(|list| **list == *routes) {
                found = Some((id, list));
            }
            true
        });
        if let Some(way) = found {
            return way;
        }
        let routes = Arc::<[Route]>::from(routes);
        let id = RouteId::holding(Arc::clone(&routes));
        ways.push((id.downgrade(), Arc::downgrade(&routes)));
        (id, routes)
    }
}
/// The connector for the requests that have these routes.
struct OnRoutes {
    connector: HttpConnector,
    routes: Arc<[Route]>,
    /// What the lookup has left of the connector's own time.
    left: Duration,
}
impl Connector for OnRoutes {
    fn connect(&self, target: straumr_http::Target) -> Connect<'_> {
        let given = Some((&*self.routes, self.left));
        Box::pin(self.connector.open(target, given))
    }
}
impl HttpConnector {
    /// Trust what this machine trusts and use its proxy settings:
    /// [`ProxyConnector::shared_system`]. Each call gives a clone of the one connector of
    /// this process.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use straumr_proxy::HttpConnector;
    ///
    /// # fn main() -> std::io::Result<()> {
    /// let connector = Arc::new(HttpConnector::shared_system()?);
    /// let config = straumr_http::Config {
    ///     connector: connector.clone(),
    ///     ..Default::default()
    /// };
    /// // The same for WebSockets: `Dialer::new().with_connector(connector.clone())`.
    /// // Once the user has dealt with a password that a proxy refused:
    /// connector.proxies().clear_refusals();
    /// # let _ = config;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// It fails where the trust is a bundle of roots and none is installed. A program that
    /// can do without TLS goes on with [`Self::shared_without_roots`]:
    ///
    /// ```no_run
    /// use straumr_proxy::{HttpConnector, WithCauses};
    ///
    /// let connector = HttpConnector::shared_system().unwrap_or_else(|error| {
    ///     eprintln!("no certificates, so only http:// will work: {}", WithCauses(&error));
    ///     HttpConnector::shared_without_roots()
    /// });
    /// # let _ = connector;
    /// ```
    #[cfg(feature = "system-trust")]
    pub fn shared_system() -> std::io::Result<Self> {
        ProxyConnector::shared_system().map(Self::new)
    }
    /// Use the proxy settings of this machine and trust the roots that are compiled in:
    /// [`ProxyConnector::shared`]. A build without any refuses TLS before a dial.
    pub fn shared() -> Self {
        Self::new(ProxyConnector::shared())
    }
    /// Use the proxy settings of this machine and make no TLS connection to an origin or a
    /// proxy, whichever roots are compiled in: [`TlsPolicy::disabled`]. Plain `http://` and
    /// `ws://` work, unless they go through an `https://` proxy. Whatever needs TLS fails
    /// before it is dialled. It shares its memory with [`Self::shared`].
    ///
    /// The proxy settings can name a PAC script at an `https://` location. That is fetched as
    /// for [`Self::shared`], with the roots that are compiled in, or by Windows and macOS. If
    /// TLS with its server fails, so does every request that would have asked it.
    pub fn shared_without_roots() -> Self {
        Self::new(ProxyConnector::shared().with_tls(TlsPolicy::disabled()))
    }
    /// Through these routes, with their memory.
    pub fn new(routes: ProxyConnector) -> Self {
        Self {
            routes,
            forward: false,
            refusals: false,
            ways: Ways(Arc::new(WaysLock::new(Vec::new()))),
        }
    }
    /// Forward plain HTTP/1.1 through HTTP(S) proxies. Keep tunnels for
    /// address overrides, custom CONNECT headers, connection-bound logins and
    /// targets that ask for one.
    pub fn forward_http(mut self) -> Self {
        self.forward = true;
        self
    }
    /// Hand a 407 to the caller as the response, headers and body included, where
    /// it answers a request that was [forwarded](Self::forward_http). Without this
    /// such a request fails, as one always does after a 407 to a CONNECT: with
    /// `ProxyAuthenticationRequired`, `ProxyAuthenticationRejected`,
    /// `ProxyDigestRenewalExhausted`, or what else keeps the login from being made.
    ///
    /// The login is judged and a refusal is remembered all the same, and
    /// [`ProxyConnector::on_failure`] hears the error that it would have been. The
    /// client deals with the response as with any other: a download that is being
    /// resumed accepts none but the rest of its file.
    pub fn refusals_as_responses(mut self) -> Self {
        self.refusals = true;
        self
    }
    /// What finds the routes and remembers refused logins, for
    /// [`ProxyConnector::clear_refusals`] and [`ProxyConnector::resolver`].
    pub fn proxies(&self) -> &ProxyConnector {
        &self.routes
    }
    /// Check remembered refusals for this dial, including forwarding eligibility,
    /// the address override and the request deadline. Discovery runs again on dial.
    pub async fn check_route(&self, request: &straumr_http::Target) -> Result<(), ConnectError> {
        let target = Target::from_url(request.origin.url()).map_err(ConnectError::without_route)?;
        let (end, limit) = self.routes.within(&request.deadline);
        let mode = Mode::for_request(self.forward, request, &target);
        self.routes
            .check_routes(&target, request.address, mode, end, limit)
            .await
    }

    /// `given`: the routes, if they were looked up before, and the time that this left.
    async fn open(
        &self,
        request: straumr_http::Target,
        given: Option<(&[Route], Duration)>,
    ) -> straumr_http::Result<Transport> {
        let end = request.deadline.end();
        let failed = |error| connector_error(error, end);
        let target = Target::from_url(request.origin.url())
            .map_err(|e| failed(ConnectError::without_route(e)))?;
        let (cutoff, limit) = match given {
            Some((_, left)) => ProxyConnector::capped(&request.deadline, left),
            None => self.routes.within(&request.deadline),
        };
        let given = given.map(|(routes, _)| routes);
        let opened = self.transport(&request, &target, given, cutoff, limit);
        self.routes.report(&target, opened.await).map_err(failed)
    }
    async fn find(&self, target: Target, deadline: &Cutoff) -> straumr_http::Result<Routed> {
        let (own, end, limit) = self.routes.lookup_budget(deadline);
        let found = self.routes.find(&target, &end, limit, None).await;
        let found = self.routes.report(&target, found);
        let found = found.map_err(|e| connector_error(e, deadline.end()))?;
        let (route, routes) = self.ways.of(found);
        let connector = Arc::new(OnRoutes {
            connector: self.clone(),
            routes,
            left: own.left(),
        });
        Ok(Routed::new(route, connector))
    }
    async fn transport(
        &self,
        request: &straumr_http::Target,
        target: &Target,
        given: Option<&[Route]>,
        end: Cutoff,
        limit: TimeLimit,
    ) -> Result<Transport, ConnectError> {
        let plan = Plan {
            end: end.clone(),
            limit,
            shared_out: false,
            mode: Mode::for_request(self.forward, request, target),
        };
        let spent = plan.timeout(ConnectStep::OriginTls);
        let session = match request.plan() {
            OriginPlan::Plain(protocol) => OriginSession::Plain(protocol),
            OriginPlan::Tls(offer) => {
                let prepare = async {
                    offer
                        .prepare(&self.routes.origin_tls)
                        .await
                        .map_err(Error::OriginTlsSetup)
                };
                OriginSession::Tls(
                    end.race(prepare, plan.timeout(ConnectStep::OriginTls))
                        .await
                        .map_err(ConnectError::without_route)?,
                )
            }
        };
        let means = Means {
            driver: request.driver,
            context: request.context.clone(),
            stream_kind: crate::StreamKind::Duplex,
        };
        let found;
        let routes = if let Some(given) = given {
            given
        } else {
            found = self
                .routes
                .find(target, &end, limit, Some(means.context.connection()))
                .await?;
            &*found
        };
        let opened = self
            .routes
            .open(target, routes, request.address, means, plan);
        let tunnel = match opened.await? {
            Opened::Target(tunnel) => tunnel,
            Opened::Forward(mut inner, way, login) => {
                let hop = inner.get_mut().hop();
                let (io, taken) = Watched::new(inner.into_inner());
                return Ok(Transport::forward(
                    io,
                    Box::new(Forwarding {
                        login,
                        taken,
                        call: Call {
                            routes: self.routes.clone(),
                            target: target.clone(),
                            way,
                            refusals: self.refusals,
                        },
                    }),
                    hop,
                ));
            }
        };
        let way = tunnel.way().clone();
        let transport = match session {
            OriginSession::Plain(protocol) => {
                let hop = tunnel.hop();
                return Ok(Transport::tunnel(tunnel, protocol, hop));
            }
            OriginSession::Tls(session) => {
                // Outside of the race, which can end before it has begun, and which can turn a
                // finished handshake down.
                let mut tunnel = Unclaimed::new(tunnel);
                let claim = tunnel.claim();
                let opened = end.race(open(session, tunnel), spent).await;
                if opened.is_ok() {
                    claim.settle();
                }
                opened
            }
        };
        let transport = transport
            .inspect_err(|e| origin_failure(way.place, e))
            .map_err(|e| way.failed(e))?;
        Ok(transport)
    }
}
async fn open(session: Negotiation, io: impl Duplex + 'static) -> crate::Result<Transport> {
    session.open(io).await.map_err(Error::OriginTls)
}
fn origin_failure(route: ProxyRoute, error: &Error) {
    report!(Event::ProxyOriginTlsFailed {
        route,
        cause: match error {
            Error::Timeout { .. } => ProxyOriginTlsFailure::Timeout,
            Error::OriginTls(source) => ProxyOriginTlsFailure::Failed(failure_cause(source)),
            _ => ProxyOriginTlsFailure::Failed(TlsCause::Unknown),
        }
    });
}
impl Connector for HttpConnector {
    /// The TLS policy for origins, and that for proxies if the [`Resolver`](crate::Resolver)
    /// was given an `https` one. Nothing is looked up.
    fn check(&self) -> straumr_http::Result<()> {
        let checked = self.routes.check_policies();
        checked.map_err(|e| http_error(ConnectError::without_route(e)))
    }
    /// Of a script, for plain HTTP alone: it does not see the path of a request with TLS. The
    /// requests that it gives the same list of proxies share their connections.
    fn router(&self, origin: straumr_http::RouteOrigin<'_>) -> Option<&dyn straumr_http::Router> {
        self.routes
            .resolver()
            .path_dependent(&origin.url())
            .then_some(self)
    }
    /// Every step of `open` ends at the deadline by itself. Ended from outside
    /// it would leave no error to report, nor to say what took so long.
    fn connect(&self, target: straumr_http::Target) -> Connect<'_> {
        Box::pin(self.open(target, None))
    }
}
impl straumr_http::Router for HttpConnector {
    fn route<'a>(&'a self, path: &'a straumr_http::RoutePath, deadline: &'a Cutoff) -> Routing<'a> {
        let url = path.url();
        // The client polls this only where it knows no connection for the path, which is
        // seldom, and the lookup is a future of some kilobytes. So nothing is made before that.
        Box::pin(async move {
            let target = Target::from_url(url)
                .map_err(|e| connector_error(ConnectError::without_route(e), deadline.end()))?;
            Box::pin(self.find(target, deadline)).await
        })
    }
}
/// A failure while opening the connection, before any request on it, with the
/// stage it was in. `end` is that of the client.
pub(crate) fn connector_error(error: ConnectError, end: Deadline) -> HttpError {
    let stage = stage(error.error());
    let spent = match *error.error() {
        Error::Timeout {
            limit, shared_out, ..
        } => Some((limit, shared_out)),
        _ => None,
    };
    let error = http_error(error).at_stage(stage);
    match spent {
        // Each part of its time is one of the same limit.
        Some((TimeLimit::Connector, _)) => error.of_own_limit(),
        Some((TimeLimit::Caller, false)) => error.of_deadline(end),
        _ => error,
    }
}
/// Named as on a direct connection for whatever that has too.
fn stage(error: &Error) -> ConnectStage {
    match error.step() {
        Some(ConnectStep::Dial(_, DialStep::Lookup)) => ConnectStage::Resolve,
        Some(ConnectStep::Dial(_, DialStep::Connect)) => ConnectStage::Dial,
        Some(ConnectStep::OriginTls) => ConnectStage::Tls,
        Some(
            ConnectStep::Routes
            | ConnectStep::Login
            | ConnectStep::ProxyTls
            | ConnectStep::Handshake,
        )
        | None => ConnectStage::Connector,
    }
}
/// A failure on the forward path, where the HTTP client owns the request.
pub(crate) fn http_error(error: ConnectError) -> HttpError {
    let mut told = None;
    let kind = match error.error() {
        Error::BlockingSetup(_) => ErrorKind::Local(LocalKind::Socket),
        Error::Entropy(_) => ErrorKind::Local(LocalKind::Random),
        Error::Misuse(_) | Error::Internal(_) => ErrorKind::Local(LocalKind::Invariant),
        Error::ProxyTlsSetup(_) | Error::OriginTlsSetup(_) => ErrorKind::TlsSetup,
        Error::Timeout { .. } => ErrorKind::ConnectTimeout,
        // Only the challenge tells us whether the proxy speaks Unicode.
        Error::Unsupported(crate::UnsupportedFeature::NtlmWithoutUnicode) => ErrorKind::Proxy,
        Error::Invalid(_)
        | Error::InvalidConnect(_)
        | Error::InvalidLimit(_)
        | Error::InvalidEnvironment(_)
        | Error::InvalidSystemSettings(_)
        | Error::Unsupported(_) => ErrorKind::Invalid,
        Error::OriginTls(source) => {
            return straumr_http::TlsFailure::new(TlsPeer::Origin, source).with_plain_source(error);
        }
        Error::ProxyTls { source, .. } => {
            return straumr_http::TlsFailure::new(TlsPeer::Proxy, source).with_plain_source(error);
        }
        Error::DigestRenewalExhausted { .. } => ErrorKind::ProxyDigestRenewalExhausted,
        Error::AuthenticationRequired => ErrorKind::ProxyAuthenticationRequired,
        Error::AuthenticationRejected { .. }
        | Error::HeaderRejected
        | Error::ExchangeRejected
        | Error::LoginDenied { .. } => ErrorKind::ProxyAuthenticationRejected,
        Error::Refused { status } => ErrorKind::ProxyRefused((*status).into()),
        Error::Socks(reply) => ErrorKind::Socks(*reply),
        Error::Dial { source, .. } => {
            told = Some(source.diagnostic());
            ErrorKind::of_dial(source)
        }
        // ConnectError stays the direct source: a provider's own cause can concern
        // another connection.
        Error::LoginProvider(_) => ErrorKind::Local(LocalKind::LoginProvider),
        Error::DigestCountExhausted | Error::LoginCapacity | Error::LookupCapacity => {
            ErrorKind::Local(LocalKind::ProxyCapacity)
        }
        // The proxy broke, went over a limit, or its settings or script
        // failed: all before the request, all the proxy's business.
        Error::Io(_)
        | Error::NotReady(_)
        | Error::Closed
        | Error::Protocol(_)
        | Error::SettingsProgram { .. }
        | Error::KdeSettings { .. }
        | Error::MacOsSettings(_)
        | Error::SystemRead(_)
        | Error::SettingsThread(_)
        | Error::WinHttpSettings(_)
        | Error::Script(_)
        | Error::PacLookup { .. }
        | Error::MissingEngine => ErrorKind::Proxy,
    };
    let tls = error.tls().map(|(peer, tls)| (peer, tls.clone()));
    // The `Debug` of this crate's errors quotes nobody.
    let failure = HttpError::with_plain_source(kind, error);
    let failure = match told {
        Some(told) => failure.told_as(told),
        None => failure,
    };
    match tls {
        Some((peer, tls)) => failure.with_tls(peer, tls),
        None => failure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_challenge_and_unsupported_configuration_have_different_causes() {
        use crate::UnsupportedFeature::{NtlmWithoutUnicode, SocksHeaders};

        for (feature, kind) in [
            (NtlmWithoutUnicode, ErrorKind::Proxy),
            (SocksHeaders, ErrorKind::Invalid),
        ] {
            let error = ConnectError::without_route(Error::Unsupported(feature));
            assert_eq!(http_error(error).kind(), kind);
        }
    }

    #[test]
    fn local_login_and_lookup_failures_keep_the_connection_as_their_source() {
        use std::error::Error as _;
        use straumr_diagnostics::HttpFailure;

        use std::io;
        let provider =
            Error::LoginProvider(Box::new(Error::OriginTls(io::Error::other("private"))));
        for (error, kind) in [
            (provider, LocalKind::LoginProvider),
            (Error::DigestCountExhausted, LocalKind::ProxyCapacity),
            (Error::LoginCapacity, LocalKind::ProxyCapacity),
            (Error::LookupCapacity, LocalKind::ProxyCapacity),
        ] {
            let reader = error.io_kind();
            let failure = http_error(ConnectError::without_route(error));
            assert_eq!(failure.kind(), ErrorKind::Local(kind));
            assert_eq!(failure.diagnostic(), HttpFailure::Local(None));
            assert!(failure.source().unwrap().is::<ConnectError>());
            assert!(failure.tls().is_none());
            assert!(!format!("{failure:?}").contains("private"));
            assert_eq!(io::Error::from(failure).kind(), reader);
        }
        let renewal = Error::DigestRenewalExhausted { remembered: false };
        let failure = http_error(ConnectError::without_route(renewal));
        assert_eq!(failure.kind(), ErrorKind::ProxyDigestRenewalExhausted);
        assert_eq!(failure.diagnostic(), HttpFailure::Proxy);
    }

    #[test]
    fn only_plain_http_is_pooled_by_path() {
        let connector = HttpConnector::new(ProxyConnector::new(crate::Resolver::pac_script("")));
        let ask = |connector: &HttpConnector, url: &str| {
            let origin = straumr_http::OriginHost::from_url(url.parse().unwrap()).unwrap();
            connector.router(origin.routing_origin()).is_some()
        };
        assert_eq!(
            ask(&connector, "HTTP://host/path"),
            cfg!(any(feature = "pac", target_os = "macos"))
        );
        assert!(!ask(&connector, "https://host/path"));
        let connector = HttpConnector::new(ProxyConnector::new(crate::Resolver::direct()));
        assert!(!ask(&connector, "http://host/path"));
    }

    /// Whatever tells two lists apart is of the answer: the order, and the login.
    #[test]
    fn a_list_of_routes_has_one_id_for_as_long_as_somebody_has_it() {
        let connector = HttpConnector::new(ProxyConnector::new(crate::Resolver::direct()));
        let proxy = |url: &str| Route::Proxy(crate::Proxy::parse(url).unwrap());
        let list = || vec![proxy("http://p"), Route::Direct];
        let id = |routes| connector.ways.of(routes).0;
        let first = id(list());
        assert!(first == connector.clone().ways.of(list()).0);
        let others = [
            vec![Route::Direct, proxy("http://p")],
            vec![proxy("http://p")],
            vec![proxy("http://u:p@p"), Route::Direct],
        ];
        let others = others.map(id);
        assert!(others.iter().all(|other| *other != first));
        assert_eq!(connector.ways.0.lock().len(), 4);
        let secret = std::sync::Weak::clone(&connector.ways.0.lock()[3].1);
        assert!(secret.upgrade().is_some());
        drop(others);
        assert!(secret.upgrade().is_none());
        assert_eq!(first, id(list()));
        assert_eq!(connector.ways.0.lock().len(), 1);
    }

    #[test]
    fn policies_are_checked_for_what_is_known_without_a_lookup() {
        use crate::{Origin, Proxy, ProxyConfig, ProxySlot, Resolver, Route, SystemSettings};
        let unusable = || {
            TlsPolicy::custom(|_, _| panic!("there is no target yet"))
                .with_client_policy(Default::default())
        };
        let proxy = |url: &str| Proxy::parse(url).unwrap();
        let fixed = |url: &str| Resolver::routes(vec![Route::Proxy(proxy(url))]);
        let explicit = |url: &str| {
            let config = ProxyConfig {
                https: url.into(),
                ..ProxyConfig::default()
            };
            Resolver::explicit(&config).unwrap()
        };
        let given = |url: &str| {
            let mut settings = SystemSettings::new(Origin::Application);
            settings.proxies.fallback = ProxySlot::from(proxy(url));
            let environment = [("", ""); 0];
            let resolver = Resolver::builder().environment(environment);
            resolver.settings(settings).build()
        };
        let (plain, secure) = ("http://p.test", "https://p.test");
        for (resolver, known) in [
            (fixed(plain), false),
            (fixed(secure), true),
            (explicit(plain), false),
            (explicit(secure), true),
            (given(plain), false),
            (given(secure), true),
            (Resolver::pac_url("https://p.test/proxy.pac"), false),
        ] {
            let routes = ProxyConnector::new(resolver);
            assert!(HttpConnector::new(routes.clone()).check().is_ok());
            let origin = HttpConnector::new(routes.clone().with_origin_tls(unusable()));
            assert_eq!(origin.check().unwrap_err().kind(), ErrorKind::TlsSetup);
            let routes = routes.with_proxy_tls(unusable());
            assert_eq!(routes.prepare().is_err(), known);
            let proxies = HttpConnector::new(routes);
            let error = proxies.check().err();
            let kind = error.map(|error| error.kind());
            assert_eq!(kind, known.then_some(ErrorKind::TlsSetup));
        }
    }

    #[test]
    fn a_failure_has_the_stage_of_its_step() {
        use crate::{DialTarget, SocksReply};
        for (step, stage) in [
            (
                ConnectStep::Dial(DialTarget::Proxy, DialStep::Lookup),
                ConnectStage::Resolve,
            ),
            (
                ConnectStep::Dial(DialTarget::Origin, DialStep::Connect),
                ConnectStage::Dial,
            ),
            (ConnectStep::OriginTls, ConnectStage::Tls),
            (ConnectStep::ProxyTls, ConnectStage::Connector),
            (ConnectStep::Routes, ConnectStage::Connector),
        ] {
            let error = ConnectError::without_route(Error::Timeout {
                step,
                limit: TimeLimit::Caller,
                shared_out: true,
            });
            let error = connector_error(error, Deadline::NEVER);
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            assert_eq!(error.connect_stage(), Some(stage), "{step:?}");
        }
        for reply in [
            SocksReply::V4(straumr_time::Socks4Reply::decode(91).unwrap_err()),
            SocksReply::V5(straumr_time::Socks5Reply::decode(5).unwrap_err()),
        ] {
            let error = ConnectError::without_route(Error::Socks(reply));
            let error = connector_error(error, Deadline::NEVER);
            assert_eq!(error.kind(), ErrorKind::Socks(reply));
            assert_eq!(error.connect_stage(), Some(ConnectStage::Connector));
            let own = std::error::Error::source(&error).unwrap();
            let own = own.downcast_ref::<ConnectError>().unwrap();
            assert!(matches!(own.error(), Error::Socks(same) if *same == reply));
        }
    }
}
