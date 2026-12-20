//! Routing and authentication for the HTTP client.
use crate::{
    Error, ProxyConnector, Target,
    connector::{Forward, Plan, until},
};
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
        let target = Target::from_url(&request.url).map_err(reduce)?;
        self.routes
            .report(&target, self.transport(&request, &target).await)
            .map_err(reduce)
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
        until(end, async {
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
    fn authorization(&self) -> Option<&http::HeaderValue> {
        self.login.auth.as_ref()
    }
    fn before_write(&mut self) -> straumr_http::Result<()> {
        if let Some(permit) = &mut self.login.permit {
            permit.forwarding().map_err(reduce)?;
        }
        Ok(())
    }
    fn response(&mut self, status: http::StatusCode) -> straumr_http::Result<()> {
        let refused = status == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED;
        if let Some(mut permit) = self.login.permit.take() {
            permit.pending = false;
            if refused {
                permit.refused();
            } else {
                permit.accepted();
            }
        }
        if refused {
            let reason = if self.login.auth.is_some() {
                Error::AuthenticationRejected
            } else {
                Error::AuthenticationRequired
            };
            return self
                .routes
                .report(&self.target, Err(reason))
                .map_err(reduce);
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
fn reduce(e: Error) -> HttpError {
    match e {
        Error::Timeout => HttpError::ConnectTimeout,
        Error::Invalid(_) | Error::Unsupported(_) => HttpError::Invalid,
        Error::OriginTls(_) => HttpError::OriginTls,
        Error::ProxyTls { .. } => HttpError::ProxyTls,
        Error::AuthenticationRequired => HttpError::ProxyAuthenticationRequired,
        Error::AuthenticationRejected => HttpError::ProxyAuthenticationRejected,
        Error::Refused { status } => HttpError::ProxyRefused(status),
        Error::Socks(code) => HttpError::Socks(code),
        Error::Dial(_) => HttpError::Connect,
        _ => HttpError::Proxy,
    }
}
