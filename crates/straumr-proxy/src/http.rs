//! Routing and authentication for HTTP and WebSocket connectors.
use crate::model::{ProxyLookupFailure as Lookup, ProxyOriginTlsFailure};
use crate::telemetry::Event;
use crate::{
    ConnectError, ConnectFailure as Failure, ConnectStep, DialStep, ProxyConnector, RouteError,
    RouteStep, Target, TimeLimit, TlsPolicy,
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
use straumr_base::time::Cutoff;
use straumr_base::time::Deadline;
use straumr_diagnostics::report;
use straumr_dial::{
    Connect, ConnectError as ConnectionError, ConnectLimit, ConnectReason as Reason, Connector,
    ConnectorStage, OriginPlan, OriginSession, RouteId, Routed, Routing, TlsPeer, Transport,
    WeakRouteId,
};
use straumr_tls::failure_cause;

use std::sync::Arc;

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
    left: straumr_base::time::Remaining,
}
impl Connector for OnRoutes {
    fn connect(&self, target: straumr_dial::Target) -> Connect<'_> {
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
    pub async fn check_route(&self, request: &straumr_dial::Target) -> Result<(), ConnectError> {
        let target = Target::from_url(request.origin.url()).map_err(ConnectError::lookup)?;
        let (end, limit) = self.routes.within(&request.deadline);
        let mode = Mode::for_request(self.forward, request, &target);
        self.routes
            .check_routes(&target, request.address, mode, end, limit)
            .await
    }

    /// `given`: the routes, if they were looked up before, and the time that this left.
    async fn open(
        &self,
        request: straumr_dial::Target,
        given: Option<(&[Route], straumr_base::time::Remaining)>,
    ) -> straumr_dial::ConnectResult<Transport> {
        let end = request.deadline.end();
        let failed = |error| connector_error(error, end);
        let target =
            Target::from_url(request.origin.url()).map_err(|e| failed(ConnectError::lookup(e)))?;
        let (cutoff, limit) = match given {
            Some((_, left)) => ProxyConnector::capped(&request.deadline, left.timeout()),
            None => self.routes.within(&request.deadline),
        };
        let given = given.map(|(routes, _)| routes);
        let opened = self.transport(&request, &target, given, cutoff, limit);
        self.routes.report(&target, opened.await).map_err(failed)
    }
    async fn find(&self, target: Target, deadline: &Cutoff) -> straumr_dial::ConnectResult<Routed> {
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
        request: &straumr_dial::Target,
        target: &Target,
        given: Option<&[Route]>,
        end: Cutoff,
        limit: TimeLimit,
    ) -> Result<Transport, ConnectError> {
        let plan = Plan {
            end: end.clone(),
            limit,
            mode: Mode::for_request(self.forward, request, target),
        };

        let session = match request.plan() {
            OriginPlan::Plain(protocol) => OriginSession::Plain(protocol),
            OriginPlan::Tls(offer) => {
                let prepare = async {
                    offer
                        .prepare(&self.routes.origin_tls)
                        .await
                        .map_err(|e| Failure::OriginTlsSetup(e.into()))
                };
                OriginSession::Tls(
                    end.race(prepare, Failure::OriginSetupTimeout(limit))
                        .await
                        .map_err(ConnectError::before)?,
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
        let opened = self.routes.open::<crate::forward::Forward>(
            target,
            routes,
            request.address,
            means,
            plan,
        );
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
                let opened = end
                    .race(async { session.open(tunnel).await.map_err(Some) }, None)
                    .await;
                if opened.is_ok() {
                    claim.settle();
                }
                opened
            }
        };
        transport.map_err(|error| {
            let route = way.route;
            let (cause, failure) = match error {
                Some(source) => (
                    ProxyOriginTlsFailure::Failed(failure_cause(&source)),
                    Failure::OriginTls { route, source },
                ),
                None => (
                    ProxyOriginTlsFailure::Timeout(limit),
                    Failure::OriginTimeout { route, limit },
                ),
            };
            report!(Event::ProxyOriginTlsFailed {
                route: way.place,
                cause
            });
            ConnectError::new(failure, way.others)
        })
    }
}
impl Connector for HttpConnector {
    /// The TLS policy for origins, and that for proxies if the [`Resolver`](crate::Resolver)
    /// was given an `https` one. Nothing is looked up.
    fn check(&self) -> straumr_dial::ConnectResult<()> {
        let checked = self.routes.check_policies();
        checked.map_err(|e| unstaged_error(ConnectError::before(e)))
    }
    /// Of a script, for plain HTTP alone: it does not see the path of a request with TLS. The
    /// requests that it gives the same list of proxies share their connections. What a client
    /// remembers of its answers is void after
    /// [`Resolver::network_changed`](crate::Resolver::network_changed).
    fn router(
        &self,
        origin: straumr_dial::RouteOrigin<'_>,
    ) -> Option<straumr_dial::RouteSource<'_>> {
        let resolver = self.routes.resolver();
        let changes = resolver.network().of_routes();
        resolver
            .path_dependent(&origin.url())
            .then(|| straumr_dial::RouteSource::new(self, changes))
    }
    /// Every step of `open` ends at the deadline by itself. Ended from outside
    /// it would leave no error to report, nor to say what took so long.
    fn connect(&self, target: straumr_dial::Target) -> Connect<'_> {
        Box::pin(self.open(target, None))
    }
}
impl straumr_dial::Router for HttpConnector {
    fn route<'a>(&'a self, path: &'a straumr_dial::RoutePath, deadline: &'a Cutoff) -> Routing<'a> {
        let url = path.url();
        // The client polls this only where it knows no connection for the path, which is
        // seldom, and the lookup is a future of some kilobytes. So nothing is made before that.
        Box::pin(async move {
            let target = Target::from_url(url)
                .map_err(|e| connector_error(ConnectError::lookup(e), deadline.end()))?;
            Box::pin(self.find(target, deadline)).await
        })
    }
}
/// A failure while opening the connection, before any request on it, with the
/// stage it was in. `end` is that of the client.
pub(crate) fn connector_error(error: ConnectError, end: Deadline) -> ConnectionError {
    let stage = stage(error.error());
    map_error(error, Some(end)).at_stage(stage)
}
/// Named as on a direct connection for whatever that has too.
fn stage(error: &Failure) -> ConnectorStage {
    match error.step() {
        Some(ConnectStep::Route(RouteStep::Dial(_, DialStep::Lookup))) => ConnectorStage::Resolve,
        Some(ConnectStep::Route(RouteStep::Dial(_, DialStep::Connect))) => ConnectorStage::Dial,
        Some(ConnectStep::OriginTls) => ConnectorStage::Tls,
        Some(
            ConnectStep::Routes
            | ConnectStep::Route(RouteStep::Login | RouteStep::ProxyTls | RouteStep::Handshake),
        )
        | None => ConnectorStage::Connector,
    }
}
/// A failure on the forward path, where the HTTP client owns the request.
pub(crate) fn unstaged_error(error: ConnectError) -> ConnectionError {
    map_error(error, None)
}
fn map_error(error: ConnectError, end: Option<Deadline>) -> ConnectionError {
    let timeout = |limit: TimeLimit, waiting| Reason::Timeout {
        waiting,
        limit: match limit {
            TimeLimit::Connector | TimeLimit::ConnectorShare => ConnectLimit::Connector,
            TimeLimit::Caller => end.map_or(ConnectLimit::Share, ConnectLimit::Deadline),
            TimeLimit::CallerShare => ConnectLimit::Share,
        },
    };
    let kind = match error.error() {
        Failure::EmptyPlan => Reason::Invariant,
        Failure::LookupTimeout(limit)
        | Failure::BeforeNextRoute(limit)
        | Failure::OriginSetupTimeout(limit)
        | Failure::OriginTimeout { limit, .. } => timeout(*limit, None),
        Failure::ProxyTlsSetup(e) | Failure::OriginTlsSetup(e) => Reason::Setup(Arc::clone(e)),
        Failure::OriginTls { source, .. } => {
            Reason::Tls(straumr_dial::TlsFailure::new(TlsPeer::Origin, source))
        }
        Failure::Lookup(e) => match e.cause() {
            Lookup::Capacity => Reason::Capacity,
            Lookup::Host => Reason::ProxyLookup,
            Lookup::Internal => Reason::Invariant,
            Lookup::EmptyRoutes
            | Lookup::InvalidTarget
            | Lookup::InvalidSettings
            | Lookup::InvalidEnvironment => Reason::InvalidSettings,
            Lookup::SettingsRead
            | Lookup::MissingEngine
            | Lookup::PacDiscovery
            | Lookup::PacFetch
            | Lookup::PacEvaluation
            | Lookup::PacNative => Reason::Proxy,
            Lookup::Timeout(limit) | Lookup::BeforeNextRoute(limit) => timeout(limit, None),
        },
        Failure::Route(failed) => match &failed.error {
            RouteError::BlockingSetup(_) => Reason::Socket,
            RouteError::BlockingStream => Reason::InvalidSettings,
            RouteError::Dial { source, .. } => Reason::dial(source.error(), ConnectLimit::Share),
            RouteError::ProxyTlsSetup(e) => Reason::Setup(Arc::clone(e)),
            RouteError::ProxyTls { source, .. } => {
                Reason::Tls(straumr_dial::TlsFailure::new(TlsPeer::Proxy, source))
            }
            RouteError::Timeout { limit, waiting, .. } => timeout(*limit, *waiting),
            RouteError::Handshake(e) => {
                use crate::error::HandshakeFault as Fault;
                match e.assess().1 {
                    Fault::Entropy => Reason::Random,
                    Fault::Misuse | Fault::Internal => Reason::Invariant,
                    Fault::Invalid | Fault::Unsupported => Reason::InvalidSettings,
                    Fault::Renewal => Reason::DigestRenewalExhausted,
                    Fault::Required => Reason::AuthenticationRequired,
                    Fault::Rejected => Reason::AuthenticationRejected,
                    Fault::Refused(status) => Reason::Refused(status.into()),
                    Fault::Socks(_) => Reason::Socks,
                    Fault::Provider => Reason::LoginProvider,
                    Fault::Capacity => Reason::Capacity,
                    Fault::Io(_) | Fault::Closed | Fault::Protocol | Fault::UnsupportedLogin => {
                        Reason::Proxy
                    }
                }
            }
        },
    };
    let pac = error
        .tls()
        .and_then(|(peer, e)| (peer == TlsPeer::PacServer).then(|| e.clone()));
    let mut failure = ConnectionError::new(kind).with_source(error);
    if let Some(e) = pac {
        failure = failure.pac_tls(e);
    }
    failure
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HandshakeError as Error, LookupError};
    use straumr_dial::{ErrorKind, LocalKind};
    fn failed(error: impl Into<RouteError>) -> ConnectError {
        ConnectError::before(Failure::Route(crate::FailedRoute {
            route: crate::RouteTaken::Direct,
            error: error.into(),
        }))
    }

    #[test]
    fn unsupported_challenge_and_unsupported_configuration_have_different_causes() {
        let challenge = failed(Error::Unsupported(
            crate::Incompatibility::NtlmWithoutUnicode,
        ));
        assert_eq!(unstaged_error(challenge).kind(), ErrorKind::Proxy);
        let settings = ConnectError::lookup(LookupError::Unsupported(
            crate::UnsupportedFeature::SocksHeaders,
        ));
        assert_eq!(unstaged_error(settings).kind(), ErrorKind::Invalid);
    }

    /// A failure is the same one whether a lookup had it alone or through the shared read, and a
    /// shortage of places is ours wherever it was found.
    #[test]
    fn a_shared_read_and_a_nested_shortage_change_no_classification() {
        use crate::{FileFailure, InvalidInput, PacDiscovery, PacFailureCause, ScriptFailure};
        use crate::{SettingsHelper, SettingsProgramFailure, WorkerFailure};
        use std::io::ErrorKind as Io;
        type Make = fn() -> LookupError;
        let capacity = ErrorKind::Local(LocalKind::ProxyCapacity);
        let lookup = ErrorKind::Local(LocalKind::ProxyLookup);
        let rows: [(Make, ErrorKind, Io); 15] = [
            (
                || LookupError::SettingsThread(Io::QuotaExceeded.into()),
                lookup,
                Io::Other,
            ),
            (
                || LookupError::KdeSettings {
                    root: None,
                    cause: FileFailure::Worker(WorkerFailure::Stopped),
                },
                lookup,
                Io::Other,
            ),
            (
                || LookupError::SettingsProgram {
                    program: SettingsHelper::Gsettings,
                    cause: SettingsProgramFailure::Worker(WorkerFailure::Start(
                        Io::QuotaExceeded.into(),
                    )),
                },
                lookup,
                Io::Other,
            ),
            (
                || LookupError::Script(ScriptFailure::Worker(WorkerFailure::Stopped)),
                lookup,
                Io::Other,
            ),
            (
                || LookupError::PacLookup {
                    discovery: PacDiscovery::Inline,
                    cause: PacFailureCause::Evaluate(ScriptFailure::Shortage(
                        crate::model::ProxyPacShortage::NameThread,
                    ))
                    .into(),
                },
                lookup,
                Io::Other,
            ),
            (
                || LookupError::Io(Io::OutOfMemory.into()),
                lookup,
                Io::OutOfMemory,
            ),
            // It is not known to be a failure of this host.
            (
                || LookupError::Script(ScriptFailure::Inconclusive),
                ErrorKind::Proxy,
                Io::Other,
            ),
            (|| LookupError::LookupCapacity, capacity, Io::QuotaExceeded),
            (
                || LookupError::KdeSettings {
                    root: None,
                    cause: FileFailure::Worker(WorkerFailure::Capacity),
                },
                capacity,
                Io::QuotaExceeded,
            ),
            (
                || LookupError::SettingsProgram {
                    program: SettingsHelper::Gsettings,
                    cause: SettingsProgramFailure::Worker(WorkerFailure::Capacity),
                },
                capacity,
                Io::QuotaExceeded,
            ),
            (
                || LookupError::Script(ScriptFailure::Worker(WorkerFailure::Capacity)),
                capacity,
                Io::QuotaExceeded,
            ),
            (
                || LookupError::PacLookup {
                    discovery: PacDiscovery::Inline,
                    cause: PacFailureCause::Evaluate(ScriptFailure::CacheCapacity).into(),
                },
                capacity,
                Io::QuotaExceeded,
            ),
            (
                || LookupError::Invalid(InvalidInput::ProxyHost),
                ErrorKind::Invalid,
                Io::InvalidInput,
            ),
            (
                || LookupError::Io(Io::PermissionDenied.into()),
                ErrorKind::Proxy,
                Io::PermissionDenied,
            ),
            (
                || LookupError::Script(ScriptFailure::NotText),
                ErrorKind::Proxy,
                Io::Other,
            ),
        ];
        for (make, kind, io) in rows {
            let twice = LookupError::SystemRead(Arc::new(LookupError::SystemRead(make().into())));
            for error in [make(), LookupError::SystemRead(make().into()), twice] {
                assert_eq!(error.cause(), make().cause(), "{error:?}");
                assert_eq!(error.io_kind(), io, "{error:?}");
                assert_eq!(unstaged_error(ConnectError::lookup(error)).kind(), kind);
            }
        }
    }

    #[test]
    fn local_login_and_lookup_failures_keep_the_connection_as_their_source() {
        use std::error::Error as _;
        use straumr_dial::model::ConnectFailure;

        use std::io;
        let provider = Error::LoginProvider(Box::new(Failure::OriginTls {
            route: crate::RouteTaken::Direct,
            source: io::Error::other("private"),
        }));
        for (error, kind) in [
            (failed(provider), LocalKind::LoginProvider),
            (
                failed(Error::DigestCountExhausted),
                LocalKind::ProxyCapacity,
            ),
            (failed(Error::LoginCapacity), LocalKind::ProxyCapacity),
            (
                ConnectError::lookup(LookupError::LookupCapacity),
                LocalKind::ProxyCapacity,
            ),
            (
                ConnectError::lookup(LookupError::SettingsThread(io::Error::other("private"))),
                LocalKind::ProxyLookup,
            ),
        ] {
            let reader = error.error().io_kind();
            let failure = unstaged_error(error);
            assert_eq!(failure.kind(), ErrorKind::Local(kind));
            assert_eq!(failure.diagnostic(), ConnectFailure::Local(None));
            assert!(failure.source().unwrap().is::<ConnectError>());
            assert!(failure.tls().is_none());
            assert!(!format!("{failure:?}").contains("private"));
            assert_eq!(
                io::Error::from(straumr_http::Error::from(failure)).kind(),
                reader
            );
        }
        let renewal = Error::DigestRenewalExhausted { remembered: false };
        let failure = unstaged_error(failed(renewal));
        assert_eq!(failure.kind(), ErrorKind::ProxyDigestRenewalExhausted);
        assert_eq!(failure.diagnostic(), ConnectFailure::Proxy);
    }

    /// It is ours, and it is known whose TLS it was.
    #[cfg(feature = "pac")]
    #[test]
    fn a_worker_of_the_tls_of_a_pac_server_is_ours() {
        use straumr_dial::model::ConnectFailure;
        use straumr_tls::{model::TlsWorkerFailure as Worker, tls::Error as Tls};
        for (worker, kind) in [
            (Worker::Lost, LocalKind::ProxyLookup),
            (Worker::SignerWaits, LocalKind::ProxyCapacity),
        ] {
            let error = std::io::Error::other(Tls::Worker(worker));
            let fetch = straumr_dial::ConnectError::from_tls(TlsPeer::Origin, error);
            let cause = crate::PacFailureCause::Fetch(crate::PacFetchFailure::Http(fetch.into()));
            let failure = unstaged_error(ConnectError::lookup(LookupError::PacLookup {
                discovery: crate::PacDiscovery::Named,
                cause: cause.into(),
            }));
            assert_eq!(failure.kind(), ErrorKind::Local(kind));
            let (peer, tls) = failure.tls().unwrap();
            assert_eq!((peer, tls), (TlsPeer::PacServer, &Tls::Worker(worker)));
            assert!(matches!(failure.diagnostic(), ConnectFailure::PacTls(_)));
        }
    }

    #[test]
    fn every_layer_tells_of_a_login_that_was_refused() {
        use straumr_dial::LoginRefusal::{Rejected, Required};
        for (error, refusal) in [
            (Error::AuthenticationRequired, Some(Required)),
            (
                Error::AuthenticationRejected { remembered: false },
                Some(Rejected),
            ),
            (
                Error::AuthenticationRejected { remembered: true },
                Some(Rejected),
            ),
            (Error::HeaderRejected, Some(Rejected)),
            (Error::ExchangeRejected, Some(Rejected)),
            (Error::DigestRenewalExhausted { remembered: false }, None),
            (Error::LoginCapacity, None),
            (Error::Closed, None),
        ] {
            assert_eq!(error.login_refusal(), refusal);
            let error = failed(error);
            assert_eq!(error.login_refusal(), refusal);
            let error = connector_error(error, Deadline::Never);
            assert_eq!(error.login_refusal(), refusal);
            assert_eq!(straumr_http::Error::from(error).login_refusal(), refusal);
        }
    }

    #[test]
    fn only_plain_http_is_pooled_by_path() {
        let connector = HttpConnector::new(ProxyConnector::new(crate::Resolver::pac_script("")));
        let ask = |connector: &HttpConnector, url: &str| {
            let origin = straumr_dial::OriginHost::from_url(url.parse().unwrap()).unwrap();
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
        use crate::{Origin, Proxy, ProxyConfig, ProxySlot, Resolver, Route, SystemRules};
        let unusable = || {
            TlsPolicy::default()
                .with_client_policy(straumr_tls::tls::ClientPolicy::private())
                .unwrap()
                .require_extended_master_secret(false)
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
            let mut settings = SystemRules::new(Origin::Application);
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
                RouteStep::Dial(DialTarget::Proxy, DialStep::Lookup),
                ConnectorStage::Resolve,
            ),
            (
                RouteStep::Dial(DialTarget::Origin, DialStep::Connect),
                ConnectorStage::Dial,
            ),
            (RouteStep::ProxyTls, ConnectorStage::Connector),
        ] {
            let error = failed(RouteError::Timeout {
                step,
                limit: TimeLimit::CallerShare,
                waiting: None,
            });
            let error = connector_error(error, Deadline::Never);
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            assert_eq!(Some(error.stage()), Some(stage), "{step:?}");
        }
        for (failure, stage) in [
            (
                Failure::OriginSetupTimeout(TimeLimit::Caller),
                ConnectorStage::Tls,
            ),
            (
                Failure::LookupTimeout(TimeLimit::Caller),
                ConnectorStage::Connector,
            ),
        ] {
            let error = connector_error(ConnectError::before(failure), Deadline::Never);
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            assert_eq!(error.stage(), stage);
        }
        for reply in [
            SocksReply::V4(crate::Socks4Reply::decode(91).unwrap_err()),
            SocksReply::V5(crate::Socks5Reply::decode(5).unwrap_err()),
        ] {
            let error = failed(Error::Socks(reply));
            let error = connector_error(error, Deadline::Never);
            assert_eq!(error.kind(), ErrorKind::Socks);
            assert_eq!(Some(error.stage()), Some(ConnectorStage::Connector));
            let own = std::error::Error::source(&error).unwrap();
            let own = own.downcast_ref::<ConnectError>().unwrap();
            assert!(
                matches!(own.error(), Failure::Route(crate::FailedRoute{error:RouteError::Handshake(Error::Socks(same)),..}) if *same == reply)
            );
        }
    }
}
