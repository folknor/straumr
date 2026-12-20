//! The connector for straumr-http.
use crate::{Error, ProxyConnector, Target, connector::until, socket::Reactor};
use std::sync::atomic::AtomicBool;
use straumr_http::{Connect, Connector, Driver, Protocol, Transport};

/// Gives a straumr-http client proxies, and TLS to `https` origins whether or
/// not a proxy is in between.
///
/// The client cannot send absolute-form requests, so an `http` origin is
/// reached through CONNECT as well. A proxy that allows CONNECT only to port
/// 443 refuses that. The client also keeps one kind for every failed
/// connection. `ProxyConnector::on_failure` sees the reason.
#[derive(Debug, Clone, Default)]
pub struct HttpConnector(ProxyConnector);
impl HttpConnector {
    pub fn new(connector: ProxyConnector) -> Self {
        Self(connector)
    }
    async fn open(&self, request: straumr_http::Target) -> straumr_http::Result<Transport> {
        let target = Target::from_url(&request.url).map_err(reduce)?;
        self.0
            .report(&target, self.transport(&request, &target).await)
            .map_err(reduce)
    }
    async fn transport(
        &self,
        request: &straumr_http::Target,
        target: &Target,
    ) -> crate::Result<Transport> {
        let secure = match target.scheme() {
            "http" => false,
            "https" => true,
            _ => return Err(Error::Unsupported("a target that is not HTTP")),
        };
        let reactor = match request.driver {
            Driver::Blocking => Reactor::AsyncIo,
            #[cfg(feature = "tokio")]
            Driver::Tokio => Reactor::Tokio,
            // straumr-http can be built with tokio where this crate is not.
            #[allow(unreachable_patterns)]
            _ => return Err(Error::Unsupported("the tokio driver without that feature")),
        };
        let end = self.0.deadline();
        let tunnel = self
            .0
            .open(target, request.address, reactor, request.keepalive, end)
            .await?;
        if !secure {
            return Ok(Transport {
                io: Box::new(tunnel),
                protocol: request.protocol,
            });
        }
        let offer: &[&[u8]] = match request.protocol {
            Protocol::Http1 => &[b"http/1.1"],
            Protocol::Http2 => &[b"h2", b"http/1.1"],
        };
        let name = target.host();
        let handshake = async {
            self.0
                .origin_tls
                .connect(tunnel, &name, offer, &AtomicBool::default())
                .await
                .map_err(Error::OriginTls)
        };
        let tls = until(end, handshake).await?;
        let protocol = match tls.protocol() {
            Some(b"h2") => Protocol::Http2,
            _ => Protocol::Http1,
        };
        Ok(Transport {
            io: Box::new(tls),
            protocol,
        })
    }
}
impl Connector for HttpConnector {
    fn connect(&self, target: straumr_http::Target) -> Connect {
        let this = self.clone();
        Box::pin(async move { this.open(target).await })
    }
}
fn reduce(e: Error) -> straumr_http::Error {
    match e {
        Error::Timeout => straumr_http::Error::ConnectTimeout,
        Error::Invalid(_) | Error::Unsupported(_) => straumr_http::Error::Invalid,
        _ => straumr_http::Error::Connect,
    }
}
