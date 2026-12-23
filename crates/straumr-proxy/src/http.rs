//! Routing and authentication for the HTTP client.
use crate::{
    ConnectError, ConnectStep, DialStep, Error, ProxyConnector, Target, TargetScheme, TimeLimit,
    connector::Plan,
    forward::{Forward, Forwarded, Mode},
    network::Means,
    route::Way,
};
use straumr_http::{
    ClientLimits, Connect, ConnectStage, ConnectUntil, Connector, Cutoff, Deadline, Dispatch,
    Error as HttpError, ErrorKind, ForwardExchange, ForwardProxy, LocalKind, PreparedForward,
    Protocol, TlsPeer, Transport,
};

/// CONNECT by default. Opt into absolute form with [Self::forward_http].
#[derive(Debug, Clone, Default)]
pub struct HttpConnector {
    routes: ProxyConnector,
    forward: bool,
    refusals: bool,
}
impl HttpConnector {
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
        let secure = match request.origin.url().scheme() {
            "http" => false,
            "https" => true,
            _ => {
                let error = Error::Invalid(crate::InvalidInput::TargetScheme);
                return Err(ConnectError::without_route(error));
            }
        };
        // Without TLS its two steps do nothing that the time could run out on.
        let late = || plan.timeout(ConnectStep::OriginTls);
        let (early, spent) = (late(), late());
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
            keepalive: request.keepalive,
            needs_socket: false,
        };
        let opened = self.routes.open(target, request.address, means, plan);
        let (tunnel, forward) = opened.await?;
        let way = tunnel.way().clone();
        let tls_peer = tunnel.is_tls().then_some(TlsPeer::Proxy);
        if let Some(login) = forward {
            return Ok(Transport {
                io: Box::new(login.watch(tunnel)),
                protocol: Protocol::Http1,
                tls_peer,
                origin_handshake: None,
                forward: Some(Box::new(Ready {
                    login,
                    call: Call {
                        routes: self.routes.clone(),
                        target: target.clone(),
                        way,
                        refusals: self.refusals,
                    },
                })),
            });
        }
        let ready = async { session.open(tunnel).await.map_err(Error::OriginTls) };
        let transport = if secure {
            end.race(ready, spent).await
        } else {
            ready.await
        };
        let transport = transport.map_err(|e| way.failed(e))?;
        Ok(Transport {
            // Without TLS of the origin's own, its errors are the tunnel's.
            tls_peer: transport.tls_peer.or(tls_peer),
            ..transport
        })
    }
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
struct Ready {
    login: Forward,
    call: Call,
}
struct Prepared {
    login: Forwarded,
    call: Call,
}
impl ForwardProxy for Ready {
    fn authorize(
        self: Box<Self>,
        method: &http::Method,
        uri: &str,
    ) -> straumr_http::Result<PreparedForward> {
        let Self { login, call } = *self;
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
        let verdict = verdict.map_err(|e| call.failed(e));
        match call.routes.report(&call.target, verdict) {
            Err(_) if call.refusals && status == 407 => Ok(()),
            verdict => verdict.map_err(http_error),
        }
    }
}
impl Connector for HttpConnector {
    fn path_dependent(&self, url: &url::Url) -> bool {
        matches!(
            TargetScheme::parse(url.scheme()),
            Ok(TargetScheme::Web(straumr_http_core::WebScheme::Http))
        )
    }
    fn connect(&self, target: straumr_http::Target) -> Connect {
        let this = self.clone();
        Box::pin(async move { this.open(target).await })
    }

    /// Every step of `open` ends at the deadline by itself. Ended from outside
    /// it would leave no error to report, nor to say what took so long.
    fn connect_until<'a>(
        &'a self,
        target: straumr_http::Target,
        _: Option<&'a dyn straumr_http::Resolver>,
        _: &'a ClientLimits,
    ) -> ConnectUntil<'a> {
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
    // The `Debug` of this crate's errors quotes nobody.
    let failure = HttpError::with_plain_source(kind, error);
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
        | Error::SystemRead(_)
        | Error::WinHttpSettings(_)
        | Error::Script(_)
        | Error::NativePac(_)
        | Error::PacLookup { .. }
        | Error::MissingEngine => ErrorKind::Proxy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_http_uses_path_dependent_pooling() {
        let connector = HttpConnector::default();
        for (url, scheme) in [
            (
                "HTTP://host/path",
                TargetScheme::Web(straumr_http_core::WebScheme::Http),
            ),
            (
                "https://host/path",
                TargetScheme::Web(straumr_http_core::WebScheme::Https),
            ),
            (
                "ws://host/path",
                TargetScheme::Web(straumr_http_core::WebScheme::Ws),
            ),
            (
                "wss://host/path",
                TargetScheme::Web(straumr_http_core::WebScheme::Wss),
            ),
            ("imap://host:143/path", TargetScheme::Other("imap".into())),
        ] {
            let url = url::Url::parse(url).unwrap();
            assert_eq!(Target::from_url(&url).unwrap().scheme(), &scheme);
            assert_eq!(
                connector.path_dependent(&url),
                scheme == TargetScheme::Web(straumr_http_core::WebScheme::Http)
            );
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
