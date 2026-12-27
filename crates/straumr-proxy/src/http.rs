//! Routing and authentication for the HTTP client.
use crate::{
    ConnectError, ConnectStep, DialStep, Error, ProxyConnector, Target, TimeLimit, TlsPolicy,
    connector::Plan,
    forward::{Admitted, Forwarded, Mode, Watched},
    network::Means,
    route::Way,
    unclaimed::Unclaimed,
};
use straumr_diagnostics::{
    Event, HttpFailure, ProxyOriginTlsFailure, ProxyRoute, TlsCause, report,
};
use straumr_http::{
    Connect, ConnectStage, Connector, Cutoff, Deadline, Dispatch, Duplex, Error as HttpError,
    ErrorKind, ForwardExchange, ForwardProxy, LocalKind, OriginSession, PreparedForward, TlsPeer,
    Transport, TransportRoute,
};
use straumr_tls::failure_cause;

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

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
    /// `ProxyAuthenticationRequired`, `ProxyAuthenticationRejected`, or what else
    /// keeps the login from being made.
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
    async fn open(&self, request: straumr_http::Target) -> straumr_http::Result<Transport> {
        let end = request.deadline.end();
        let failed = |error| connector_error(error, end);
        let target = Target::from_url(request.origin.url())
            .map_err(|e| failed(ConnectError::without_route(e)))?;
        let (cutoff, limit) = self.routes.within(&request.deadline);
        let opened = self.transport(&request, &target, cutoff, limit).await;
        self.routes.report(&target, opened).map_err(failed)
    }
    async fn transport(
        &self,
        request: &straumr_http::Target,
        target: &Target,
        end: Cutoff,
        limit: TimeLimit,
    ) -> Result<Transport, ConnectError> {
        let plan = Plan {
            end: end.clone(),
            limit,
            shared_out: false,
            mode: Mode::for_request(self.forward, request, target),
        };
        let secure = request.origin.scheme() != straumr_http_core::h2::conn::Scheme::Http;
        // Without TLS its two steps do nothing that the time could run out on.
        let late = |step| plan.timeout(step);
        let (early, spent) = (late(ConnectStep::OriginTls), late(ConnectStep::OriginTls));
        let no_turn = late(ConnectStep::Login);
        // First, so that a policy that cannot be used reaches nobody.
        let session = async {
            let session = request.origin_session(&self.routes.origin_tls).await;
            session.map_err(Error::OriginTlsSetup)
        };
        let session = if secure {
            end.race(session, early).await
        } else {
            session.await
        };
        let session = session.map_err(ConnectError::without_route)?;
        let means = Means {
            driver: request.driver,
            context: request.context.clone(),
            needs_socket: false,
        };
        let opened = self.routes.open(target, request.address, means, plan);
        let (tunnel, forward) = opened.await?;
        let way = tunnel.way().clone();
        let tls_peer = tunnel.is_tls().then_some(TlsPeer::Proxy);
        if let Some(login) = forward {
            let (io, taken) = Watched::new(tunnel);
            let turn = login.admit(self.routes.clone(), taken);
            return Ok(Transport {
                io: Box::new(io),
                tls_peer,
                origin_handshake: None,
                route: TransportRoute::Forward(Box::new(Ready {
                    // The wait for the login is a part of what the connection may take. If
                    // there is nothing to wait for it is not too late for it.
                    turn: Turn::Waits(Box::pin(futures_lite::future::or(turn, async move {
                        end.wait().await;
                        Err(no_turn)
                    }))),
                    limit: request.deadline.end(),
                    call: Call {
                        routes: self.routes.clone(),
                        target: target.clone(),
                        way,
                        refusals: self.refusals,
                    },
                })),
            });
        }
        let transport = if secure {
            // Outside of the race, which can end before it has begun, and which can turn a
            // finished handshake down.
            let mut tunnel = Unclaimed::new(tunnel);
            let claim = tunnel.claim();
            let opened = end.race(open(session, tunnel), spent).await;
            if opened.is_ok() {
                claim.settle();
            }
            opened
        } else {
            open(session, tunnel).await
        };
        let transport = transport
            .inspect_err(|e| origin_failure(way.place, e))
            .map_err(|e| way.failed(e))?;
        Ok(Transport {
            // Without TLS of the origin's own, its errors are the tunnel's.
            tls_peer: transport.tls_peer.or(tls_peer),
            ..transport
        })
    }
}
async fn open(session: OriginSession, io: impl Duplex + 'static) -> crate::Result<Transport> {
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
/// What a forwarded request is reported with.
struct Call {
    routes: ProxyConnector,
    target: Target,
    way: Way,
    refusals: bool,
}
impl Call {
    fn failed(&self, error: Error) -> ConnectError {
        self.way.clone().failed(error)
    }
}
/// A proxy that forwards, before its request has begun.
struct Ready {
    turn: Turn,
    /// That of the client for the connection.
    limit: Deadline,
    call: Call,
}
enum Turn {
    Waits(Pin<Box<dyn Future<Output = crate::Result<Admitted>> + Send>>),
    Over(crate::Result<Box<Admitted>>),
}
struct Prepared {
    login: Forwarded,
    call: Call,
}
impl ForwardProxy for Ready {
    /// It has the turn with the password from when this is ready.
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Turn::Waits(turn) = &mut self.turn {
            let admitted = std::task::ready!(turn.as_mut().poll(cx));
            self.turn = Turn::Over(admitted.map(Box::new));
        }
        Poll::Ready(())
    }
    fn authorize(
        self: Box<Self>,
        method: &http::Method,
        uri: &str,
    ) -> straumr_http::Result<PreparedForward> {
        let Self { turn, limit, call } = *self;
        let admitted = match turn {
            Turn::Over(admitted) => admitted,
            Turn::Waits(_) => Err(Error::Misuse(crate::Misuse::NotReady)),
        };
        // It would have been a failure to connect if it had been found before the dial.
        let admitted = admitted.map_err(|e| call.failed(e));
        let admitted = call.routes.report(&call.target, admitted);
        let login = admitted.map_err(|e| connector_error(e, limit))?;
        let authorized = login.authorize(method, uri, call.routes.entropy.as_ref());
        let (header, login) = authorized.map_err(|e| http_error(call.failed(e)))?;
        Ok(PreparedForward {
            header,
            exchange: Box::new(Prepared { login, call }),
        })
    }
}
impl ForwardExchange for Prepared {
    fn before_write(&mut self) -> straumr_http::Result<()> {
        let ready = self.login.before_write();
        ready.map_err(|e| http_error(self.call.failed(e)))
    }
    fn response(
        self: Box<Self>,
        status: straumr_http_core::Status,
        challenges: &[&[u8]],
        asked: Dispatch,
    ) -> straumr_http::Result<()> {
        let Self { login, call } = *self;
        // The turn is over before the observer is called.
        let verdict = login.response(status, challenges, asked);
        if status == straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED {
            report!(Event::ProxyForward407 {
                route: call.way.place,
                complete: asked == Dispatch::Sent,
                rejected: matches!(&verdict, Err(Error::AuthenticationRejected { .. })),
            });
        }
        let verdict = verdict.map_err(|e| call.failed(e));
        match call.routes.report(&call.target, verdict) {
            Err(_)
                if call.refusals
                    && status == straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED =>
            {
                Ok(())
            }
            verdict => verdict.map_err(http_error),
        }
    }
}
impl Connector for HttpConnector {
    /// The TLS policy for origins, and that for proxies if the [`Resolver`](crate::Resolver)
    /// was given an `https` one. Nothing is looked up.
    fn check(&self) -> straumr_http::Result<()> {
        let checked = self.routes.check_policies();
        checked.map_err(|e| http_error(ConnectError::without_route(e)))
    }
    fn path_dependent(&self, url: &url::Url) -> bool {
        self.routes.resolver().path_dependent(url)
    }
    /// Every step of `open` ends at the deadline by itself. Ended from outside
    /// it would leave no error to report, nor to say what took so long.
    fn connect(&self, target: straumr_http::Target) -> Connect<'_> {
        Box::pin(self.open(target))
    }
}
/// A failure while opening the connection, before any request on it, with the
/// stage it was in. `end` is that of the client.
fn connector_error(error: ConnectError, end: Deadline) -> HttpError {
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
    match error {
        Error::Dial { step, .. }
        | Error::Timeout {
            step: ConnectStep::Dial(_, step),
            ..
        } => match step {
            DialStep::Lookup => ConnectStage::Resolve,
            DialStep::Connect => ConnectStage::Dial,
        },
        Error::Timeout {
            step: ConnectStep::OriginTls,
            ..
        }
        | Error::OriginTls(_)
        | Error::OriginTlsSetup(_) => ConnectStage::Tls,
        _ => ConnectStage::Connector,
    }
}
/// A failure on the forward path, where the HTTP client owns the request.
fn http_error(error: ConnectError) -> HttpError {
    let kind = http_kind(error.error());
    let tls = error.tls().map(|(peer, tls)| (peer, tls.clone()));
    let told = match error.error() {
        Error::Dial { source, .. } => Some(source.diagnostic()),
        Error::ProxyTls { source, .. } => Some(HttpFailure::ProxyTls(failure_cause(source))),
        Error::OriginTls(source) => Some(HttpFailure::OriginTls(failure_cause(source))),
        _ => None,
    };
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
/// The HTTP kind of a proxy error. The kinds are the HTTP client's; anything
/// finer is in the typed `straumr_proxy::Error` source.
fn http_kind(error: &Error) -> ErrorKind {
    match error {
        Error::Entropy(_) => ErrorKind::Local(LocalKind::Random),
        Error::Misuse(_) | Error::Internal(_) => ErrorKind::Local(LocalKind::Invariant),
        Error::ProxyTlsSetup(_) | Error::OriginTlsSetup(_) => ErrorKind::TlsSetup,
        Error::Timeout { .. } => ErrorKind::ConnectTimeout,
        Error::Invalid(_)
        | Error::InvalidConnect(_)
        | Error::InvalidLimit(_)
        | Error::InvalidEnvironment(_)
        | Error::InvalidSystemSettings(_)
        | Error::Unsupported(_) => ErrorKind::Invalid,
        Error::OriginTls(source) => ErrorKind::of_tls(TlsPeer::Origin, source),
        Error::ProxyTls { source, .. } => ErrorKind::of_tls(TlsPeer::Proxy, source),
        Error::AuthenticationRequired => ErrorKind::ProxyAuthenticationRequired,
        Error::AuthenticationRejected { .. } | Error::LoginDenied(_) => {
            ErrorKind::ProxyAuthenticationRejected
        }
        Error::Refused { status } => ErrorKind::ProxyRefused((*status).into()),
        Error::Socks(reply) => ErrorKind::Socks(*reply),
        Error::Dial { source, .. } => ErrorKind::of_dial(source),
        // The proxy broke, went over a limit, or its settings or script
        // failed: all before the request, all the proxy's business.
        Error::Io(_)
        | Error::NotReady(_)
        | Error::Closed
        | Error::Protocol(_)
        | Error::LoginProvider(_)
        | Error::DigestCountExhausted
        | Error::LoginCapacity
        | Error::SettingsProgram { .. }
        | Error::KdeSettings(_)
        | Error::MacOsSettings(_)
        | Error::SystemRead(_)
        | Error::WinHttpSettings(_)
        | Error::Script(_)
        | Error::PacLookup { .. }
        | Error::MissingEngine => ErrorKind::Proxy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_http_is_pooled_by_path() {
        let connector = HttpConnector::new(ProxyConnector::new(crate::Resolver::pac_script("")));
        let ask = |url: &str| connector.path_dependent(&url.parse().unwrap());
        assert_eq!(ask("HTTP://host/path"), crate::pac::Engine::AVAILABLE);
        assert!(!ask("https://host/path"));
        let connector = HttpConnector::new(ProxyConnector::new(crate::Resolver::direct()));
        assert!(!connector.path_dependent(&"http://host/path".parse().unwrap()));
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
            let proxies = HttpConnector::new(routes.with_proxy_tls(unusable()));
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
        for reply in [SocksReply::V4(91.into()), SocksReply::V5(5.into())] {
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
