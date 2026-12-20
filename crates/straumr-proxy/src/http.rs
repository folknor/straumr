//! Routing and authentication for the HTTP client.
use crate::{
    Error, ProxyConnector, Target,
    connector::{Forward, Plan, until},
    digest::Session,
};
use std::sync::Arc;
use straumr_http::{Connect, Connector, Error as HttpError, ForwardProxy, Protocol, Transport};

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
        let target = Target::from_url(&request.url).map_err(|e| reduce(&e))?;
        self.routes
            .report(&target, self.transport(&request, &target).await)
            .map_err(|e| reduce(&e))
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
                && target.scheme() == "http"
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
            Some((session, login)) => {
                match session.authorization(login, method, uri, self.routes.entropy.as_ref()) {
                    Ok(value) => Ok(Some(value)),
                    Err(Error::Entropy(_)) => Err(HttpError::RandomUnavailable),
                    Err(_) => Ok(None),
                }
            }
            None => Ok(self.login.auth.clone()),
        }
    }
    fn before_write(&mut self) -> straumr_http::Result<()> {
        if let Some(permit) = &mut self.login.permit {
            permit.forwarding().map_err(|e| reduce(&e))?;
        }
        Ok(())
    }
    fn response(
        &mut self,
        status: http::StatusCode,
        challenges: &[&[u8]],
    ) -> straumr_http::Result<()> {
        let challenged = status == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED;
        let sent = self.login.auth.is_some() || self.login.digest.is_some();
        let mut refused = challenged && sent;
        if let Some(mut permit) = self.login.permit.take() {
            permit.pending = false;
            if !challenged {
                if let Some((session, _)) = &self.login.digest {
                    session.prove();
                }
                permit.accepted();
            } else {
                let offered = Session::pick(challenges.iter().copied());
                let basic = challenges.iter().any(|c| {
                    crate::digest::parse(c)
                        .unwrap_or_default()
                        .iter()
                        .any(|c| c.scheme == "basic")
                });
                refused = match (&self.login.digest, &offered) {
                    // Only a nonce that never let anything through says the
                    // password is wrong. A stale or replaced one says nothing.
                    (Some((last, _)), Some((_, stale))) => !stale && !last.proven(),
                    (Some(_), None) => true,
                    // Basic that a Digest-only proxy did not read.
                    (None, Some(_)) => self.login.auth.is_some() && basic,
                    (None, None) => sent,
                };
                if refused {
                    permit.refused();
                } else if let Some((session, _)) = offered {
                    // The next request answers it. Retries are the caller's.
                    permit.keep(Arc::new(session));
                }
            }
        }
        if challenged {
            let reason = if refused {
                Error::AuthenticationRejected
            } else {
                Error::AuthenticationRequired
            };
            return self
                .routes
                .report(&self.target, Err(reason))
                .map_err(|e| reduce(&e));
        }
        Ok(())
    }
}
impl Connector for HttpConnector {
    fn path_dependent(&self, url: &url::Url) -> bool {
        url.scheme() == "http"
    }
    fn connect(&self, target: straumr_http::Target) -> Connect {
        let this = self.clone();
        Box::pin(async move { this.open(target).await })
    }
}
fn reduce(e: &Error) -> HttpError {
    match e {
        Error::Entropy(_) => HttpError::RandomUnavailable,
        Error::Timeout => HttpError::ConnectTimeout,
        Error::Invalid(_) | Error::InvalidEnvironment(_) | Error::Unsupported(_) => {
            HttpError::Invalid
        }
        Error::OriginTls(_) => HttpError::OriginTls,
        Error::ProxyTls { .. } => HttpError::ProxyTls,
        Error::AuthenticationRequired => HttpError::ProxyAuthenticationRequired,
        Error::AuthenticationRejected => HttpError::ProxyAuthenticationRejected,
        Error::Refused { status } => HttpError::ProxyRefused(*status),
        Error::Socks(code) => HttpError::Socks(*code),
        Error::Dial(_) | Error::OriginDial(_) | Error::ProxyDial(_) => HttpError::Connect,
        _ => HttpError::Proxy,
    }
}
