//! Routing and authentication for the HTTP client.
use crate::{
    Error, ProxyConnector, Target, TargetScheme,
    auth::LoginVerdict,
    connector::{Forward, Plan, until},
};
use straumr_http::{
    Connect, ConnectStage, Connector, Error as HttpError, ErrorKind, ForwardProxy, Protocol,
    Transport,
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
        let target = Target::from_url(&request.url).map_err(connector_error)?;
        self.routes
            .report(&target, self.transport(&request, &target).await)
            .map_err(connector_error)
    }
    async fn transport(
        &self,
        request: &straumr_http::Target,
        target: &Target,
    ) -> crate::Result<Transport> {
        let limit = self.routes.deadline();
        let end = request.deadline.min(limit);
        let plan = Plan {
            end,
            full_budget: end == limit,
            forward: self.forward
                && !request.tunnel
                && matches!(target.scheme(), TargetScheme::Http)
                && request.address.is_none()
                && request.protocol == Protocol::Http1,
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
        until(self.routes.clock.as_ref(), end, async {
            request
                .origin(tunnel, &self.routes.origin_tls)
                .await
                .map_err(Error::OriginTls)
        })
        .await
    }
}
struct Exchange {
    login: Forward,
    routes: ProxyConnector,
    target: Target,
}
impl Exchange {
    fn sends_credentials(&self) -> bool {
        self.login.auth.is_some() || self.login.digest.is_some()
    }
}
impl ForwardProxy for Exchange {
    fn authorization(&self, method: &str, uri: &str) -> Option<http::HeaderValue> {
        self.try_authorization(method, uri).ok().flatten()
    }
    fn try_authorization(
        &self,
        method: &str,
        uri: &str,
    ) -> straumr_http::Result<Option<http::HeaderValue>> {
        match &self.login.digest {
            Some((session, login)) => session
                .authorization(login, method, uri, self.routes.entropy.as_ref())
                .map(Some)
                .map_err(http_error),
            None => Ok(self.login.auth.clone()),
        }
    }
    fn before_write(&mut self) -> straumr_http::Result<()> {
        let sends_credentials = self.sends_credentials();
        if let Some(permit) = &mut self.login.permit {
            // A refusal seen since admission: the same kind as a refusal
            // remembered at admission. The client turns it into a transport
            // error if part of the head already went out.
            permit.forwarding(sends_credentials).map_err(http_error)?;
        }
        Ok(())
    }
    fn response(
        &mut self,
        status: http::StatusCode,
        challenges: &[&[u8]],
    ) -> straumr_http::Result<()> {
        let sent = self.sends_credentials();
        let (refused, digest_retry) = if let Some(mut permit) = self.login.permit.take() {
            permit.answered();
            let verdict = LoginVerdict::judge(
                status.as_u16(),
                sent,
                self.login
                    .digest
                    .as_ref()
                    .map(|(session, _)| session.as_ref()),
                || challenges.iter().copied(),
            );
            permit.record(&verdict);
            (
                matches!(verdict, LoginVerdict::Refused),
                matches!(verdict, LoginVerdict::Retry(_)),
            )
        } else {
            // Application-supplied authorization has no cached login.
            (sent, false)
        };
        if status == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            let reason = if refused {
                Error::AuthenticationRejected
            } else if !digest_retry
                && challenges.iter().copied().any(crate::digest::offers_basic)
                && let Some(error) = self.login.basic_error.take()
            {
                error
            } else {
                Error::AuthenticationRequired
            };
            return self
                .routes
                .report(&self.target, Err(reason))
                .map_err(http_error);
        }
        Ok(())
    }
}
impl Connector for HttpConnector {
    fn path_dependent(&self, url: &url::Url) -> bool {
        matches!(TargetScheme::parse(url.scheme()), Ok(TargetScheme::Http))
    }
    fn connect(&self, target: straumr_http::Target) -> Connect {
        let this = self.clone();
        Box::pin(async move { this.open(target).await })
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
        | Error::InvalidEnvironment(_)
        | Error::InvalidSystemSettings(_)
        | Error::Unsupported(_)
        | Error::Misuse(_) => ErrorKind::Invalid,
        Error::OriginTls(_) => ErrorKind::OriginTls,
        Error::ProxyTls { .. } => ErrorKind::ProxyTls,
        Error::AuthenticationRequired => ErrorKind::ProxyAuthenticationRequired,
        Error::AuthenticationRejected => ErrorKind::ProxyAuthenticationRejected,
        Error::Refused { status } => {
            http::StatusCode::from_u16(*status).map_or(ErrorKind::Proxy, ErrorKind::ProxyRefused)
        }
        Error::Socks(code) => ErrorKind::Socks((*code).into()),
        Error::OriginDial(_) | Error::ProxyDial(_) => ErrorKind::Connect,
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
            ("HTTP://host/path", TargetScheme::Http),
            ("https://host/path", TargetScheme::Https),
            ("ws://host/path", TargetScheme::Ws),
            ("wss://host/path", TargetScheme::Wss),
            ("imap://host:143/path", TargetScheme::Other("imap".into())),
        ] {
            let url = url::Url::parse(url).unwrap();
            assert_eq!(Target::from_url(&url).unwrap().scheme(), &scheme);
            assert_eq!(connector.path_dependent(&url), scheme == TargetScheme::Http);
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
