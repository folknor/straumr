//! Route and negotiation boundary. A connector is fixed for a pool's lifetime.
use super::*;
use futures_lite::{AsyncRead, AsyncWrite};
use std::{net::SocketAddr, pin::Pin};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Protocol {
    #[default]
    Http1,
    Http2,
}

#[derive(Clone)]
pub struct Target {
    pub url: Url,
    pub address: Option<SocketAddr>,
    pub protocol: Protocol,
    pub keepalive: Option<Duration>,
    pub driver: Driver,
}
#[derive(Clone, Copy, Default)]
pub enum Driver {
    #[default]
    Blocking,
    #[cfg(feature = "tokio")]
    Tokio,
}
impl Target {
    pub fn authority(&self) -> &str {
        &self.url[url::Position::BeforeHost..url::Position::AfterPort]
    }
}
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
pub struct Transport {
    pub io: Box<dyn Duplex>,
    pub protocol: Protocol,
}
pub type Connect = Pin<Box<dyn Future<Output = Result<Transport>> + Send>>;
/// Establish a ready origin stream. A TLS connector authenticates the URL
/// host even if the physical address is overridden. Proxy setup, including
/// any CONNECT negotiation, finishes before returning.
pub trait Connector: Send + Sync {
    fn connect(&self, target: Target) -> Connect;
}

pub struct Tcp;
impl Connector for Tcp {
    fn connect(&self, target: Target) -> Connect {
        Box::pin(async move {
            if target.url.scheme() != "http" {
                return Err(Error::Connect);
            }
            let addr = target.address.map(|a| a.to_string()).unwrap_or_else(|| {
                format!(
                    "{}:{}",
                    target.url.host_str().unwrap_or_default(),
                    target.url.port_or_known_default().unwrap_or(80)
                )
            });
            let keep = |socket: socket2::SockRef<'_>| -> io::Result<()> {
                socket.set_tcp_nodelay(true)?;
                if let Some(t) = target.keepalive {
                    socket.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(t))?;
                }
                Ok(())
            };
            let io: Box<dyn Duplex> = match target.driver {
                Driver::Blocking => {
                    let stream = async_net::TcpStream::connect(addr)
                        .await
                        .map_err(|_| Error::Connect)?;
                    keep((&stream).into()).map_err(|_| Error::Connect)?;
                    Box::new(stream)
                }
                #[cfg(feature = "tokio")]
                Driver::Tokio => {
                    use tokio_util::compat::TokioAsyncReadCompatExt;
                    let stream = tokio::net::TcpStream::connect(addr)
                        .await
                        .map_err(|_| Error::Connect)?;
                    keep((&stream).into()).map_err(|_| Error::Connect)?;
                    Box::new(stream.compat())
                }
            };
            Ok(Transport {
                io,
                protocol: target.protocol,
            })
        })
    }
}
