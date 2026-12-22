//! Routing and authentication for the HTTP client.
use crate::{
    Error, ProxyConnector, Target, TargetScheme,
    connector::Plan,
    forward::{Forward, Mode},
};
use straumr_http::{
    ClientLimits, Connect, ConnectStage, ConnectUntil, Connector, Error as HttpError, ErrorKind,
    ForwardProxy, Protocol, Transport,
};

/// CONNECT by default. Opt into absolute form with [Self::forward_http].
#[derive(Debug, Clone, Default)]
pub struct HttpConnector {
    routes: ProxyConnector,
    forward: bool,
}
impl HttpConnector {
    pub fn new(routes: ProxyConnector) -> Self {
        Self {
            routes,
            forward: false,
        }
    }
    /// Forward plain HTTP/1.1 through HTTP(S) proxies. Keep tunnels for
    /// address overrides, custom CONNECT headers, connection-bound logins and
    /// targets that ask for one.
    pub fn forward_http(mut self) -> Self {
        self.forward = true;
        self
    }
    async fn open(&self, request: straumr_http::Target) -> straumr_http::Result<Transport> {
        let target = Target::from_url(request.origin.url()).map_err(connector_error)?;
        self.routes
            .report(&target, self.transport(&request, &target).await)
            .map_err(connector_error)
    }
    async fn transport(
        &self,
        request: &straumr_http::Target,
        target: &Target,
    ) -> crate::Result<Transport> {
        let (end, budget) = self.routes.within(&request.deadline);
        let plan = Plan {
            end: end.clone(),
            budget,
            mode: Mode::for_request(self.forward, request, target),
        };
        let (tunnel, forward) = self
            .routes
            .open(
                target,
                request.address,
                request.driver,
                request.keepalive,
                plan,
            )
            .await?;
        if let Some(login) = forward {
            return Ok(Transport {
                io: Box::new(tunnel),
                protocol: Protocol::Http1,
                forward: Some(Box::new(Exchange {
                    login,
                    routes: self.routes.clone(),
                    target: target.clone(),
                })),
            });
        }
        let ready = async {
            request
                .origin(tunnel, &self.routes.origin_tls)
                .await
                .map_err(Error::OriginTls)
        };
        end.race(ready, Error::Timeout).await
    }
}
struct Exchange {
    login: Forward,
    routes: ProxyConnector,
    target: Target,
}
impl ForwardProxy for Exchange {
    fn authorization(&self, method: &http::Method, uri: &str) -> Option<http::HeaderValue> {
        self.try_authorization(method, uri).ok().flatten()
    }
    fn try_authorization(
        &self,
        method: &http::Method,
        uri: &str,
    ) -> straumr_http::Result<Option<http::HeaderValue>> {
        self.login
            .authorization(method, uri, self.routes.entropy.as_ref())
            .map_err(http_error)
    }
    fn before_write(&mut self) -> straumr_http::Result<()> {
        self.login.before_write().map_err(http_error)
    }
    fn response(
        &mut self,
        status: straumr_http_core::Status,
        challenges: &[&[u8]],
    ) -> straumr_http::Result<()> {
        self.routes
            .report(&self.target, self.login.response(status, challenges))
            .map_err(http_error)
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
/// A failure while opening the connection, before any request on it: it
/// carries the connector stage.
fn connector_error(error: Error) -> HttpError {
    HttpError::with_connect_source(http_kind(&error), ConnectStage::Connector, error)
}
/// A failure on the forward path, where the HTTP client owns the request.
fn http_error(error: Error) -> HttpError {
    HttpError::with_source(http_kind(&error), error)
}
/// The HTTP kind of a proxy error. The kinds are the HTTP client's; anything
/// finer is in the typed `straumr_proxy::Error` source.
fn http_kind(error: &Error) -> ErrorKind {
    match error {
        Error::Entropy(_) => ErrorKind::RandomUnavailable,
        Error::Timeout => ErrorKind::ConnectTimeout,
        Error::Invalid(_)
        | Error::InvalidConnect(_)
        | Error::InvalidLimit(_)
        | Error::InvalidEnvironment(_)
        | Error::InvalidSystemSettings(_)
        | Error::Unsupported(_)
        | Error::ProxyTlsSetup(_)
        | Error::Misuse(_) => ErrorKind::Invalid,
        Error::OriginTls(source) => ErrorKind::origin_tls(source),
        Error::ProxyTls { .. } => ErrorKind::ProxyTls,
        Error::AuthenticationRequired => ErrorKind::ProxyAuthenticationRequired,
        Error::AuthenticationRejected => ErrorKind::ProxyAuthenticationRejected,
        Error::Refused { status } => ErrorKind::ProxyRefused((*status).into()),
        Error::Socks(code) => ErrorKind::Socks((*code).into()),
        Error::OriginDial(_)
        | Error::ProxyDial(_)
        | Error::ProxyNoRoute(_)
        | Error::LocalSocket(_) => ErrorKind::Connect,
        // The proxy broke, went over a limit, or its settings or script
        // failed: all before the request, all the proxy's business.
        Error::Io(_)
        | Error::Closed
        | Error::Protocol(_)
        | Error::Internal(_)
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
    use straumr_http::SocksReply;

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
    fn socks_refusals_keep_the_reply_and_proxy_cause() {
        for (byte, reply) in [
            (5, SocksReply::ConnectionRefused),
            (91, SocksReply::RequestRejected),
            (254, SocksReply::Other(254)),
        ] {
            let error = connector_error(Error::Socks(byte));
            assert_eq!(error.kind(), ErrorKind::Socks(reply));
            assert_eq!(error.connect_stage(), Some(ConnectStage::Connector));
            assert!(matches!(
                std::error::Error::source(&error).and_then(|e| e.downcast_ref::<Error>()),
                Some(Error::Socks(code)) if *code == byte
            ));
        }
    }
}
