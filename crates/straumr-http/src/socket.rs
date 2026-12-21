//! Dialling, and the one socket type over both reactors.
use crate::Clock;
use futures_lite::{AsyncRead, AsyncWrite, FutureExt};
mod tuning;
pub use tuning::{DEFAULT_ATTEMPT_DELAY, DEFAULT_CONNECT_TIMEOUT, DEFAULT_TCP_KEEPALIVE, DnsPool};

use std::io::Result;
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

/// Which reactor sockets belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Driver {
    #[cfg(feature = "blocking")]
    #[default]
    Blocking,
    #[cfg(feature = "tokio")]
    #[cfg_attr(not(feature = "blocking"), default)]
    Tokio,
}
#[derive(Debug)]
pub enum Socket {
    #[cfg(feature = "blocking")]
    AsyncIo(async_net::TcpStream),
    #[cfg(feature = "tokio")]
    Tokio(tokio_util::compat::Compat<tokio::net::TcpStream>),
}
macro_rules! each {
    ($socket:expr, $s:ident => $do:expr) => {
        match $socket.get_mut() {
            #[cfg(feature = "blocking")]
            Socket::AsyncIo($s) => $do,
            #[cfg(feature = "tokio")]
            Socket::Tokio($s) => $do,
        }
    };
}
impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}
impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, s => Pin::new(s).poll_write(cx, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_flush(cx))
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_close(cx))
    }
}
impl Socket {
    /// Take the socket off its reactor.
    pub fn into_std(self) -> io::Result<std::net::TcpStream> {
        match self {
            #[cfg(feature = "blocking")]
            Self::AsyncIo(s) => {
                let shared: std::sync::Arc<async_io::Async<std::net::TcpStream>> = s.into();
                let socket = std::sync::Arc::try_unwrap(shared)
                    .map_err(|_| io::Error::other("the socket is shared"))?
                    .into_inner()?;
                socket.set_nonblocking(false)?;
                Ok(socket)
            }
            #[cfg(feature = "tokio")]
            Self::Tokio(s) => {
                let socket = s.into_inner().into_std()?;
                socket.set_nonblocking(false)?;
                Ok(socket)
            }
        }
    }
}

async fn connect(
    addr: SocketAddr,
    reactor: Driver,
    keepalive: Option<Duration>,
) -> io::Result<Socket> {
    let tune = |s: socket2::SockRef<'_>| -> io::Result<()> {
        s.set_tcp_nodelay(true)?;
        if let Some(time) = keepalive {
            s.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(time))?;
        }
        Ok(())
    };
    Ok(match reactor {
        #[cfg(feature = "blocking")]
        Driver::Blocking => {
            let s = async_net::TcpStream::connect(addr).await?;
            tune((&s).into())?;
            #[cfg(feature = "blocking")]
            Socket::AsyncIo(s)
        }
        #[cfg(feature = "tokio")]
        Driver::Tokio => {
            use tokio_util::compat::TokioAsyncReadCompatExt;
            let s = tokio::net::TcpStream::connect(addr).await?;
            tune((&s).into())?;
            Socket::Tokio(s.compat())
        }
    })
}

/// `localhost` and every name below it are loopback without asking DNS
/// (RFC 6761 section 6.3), so a resolver or a network cannot point them
/// elsewhere. Version 4 first: a local server bound only to 127.0.0.1 is
/// the common case.
pub async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    DnsPool::default().resolve(host, port).await
}

impl DnsPool {
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let list = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_)
                if straumr_http_core::grammar::Host::Name(host)
                    .loopback()
                    .is_some() =>
            {
                vec![
                    SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), port),
                    SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), port),
                ]
            }
            Err(_) => {
                // The OS resolver is synchronous. Keep the permit in the work
                // item so cancelling its waiter cannot admit another lookup
                // until the OS call has actually returned.
                let permit = self.0.acquire_arc().await;
                let host = host.to_owned();
                crate::offload::run(move || {
                    use std::net::ToSocketAddrs;
                    let _permit = permit;
                    (host.as_str(), port)
                        .to_socket_addrs()
                        .map(Iterator::collect)
                })
                .await?
            }
        };
        if list.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(list)
    }
}
/// Alternate the address families, starting with that of the first.
fn interleave(list: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let v6 = list.first().is_some_and(SocketAddr::is_ipv6);
    let (a, b): (Vec<_>, Vec<_>) = list.into_iter().partition(|a| a.is_ipv6() == v6);
    let (mut a, mut b) = (a.into_iter(), b.into_iter());
    let mut out = Vec::new();
    loop {
        let pair = (a.next(), b.next());
        if pair == (None, None) {
            return out;
        }
        out.extend(pair.0);
        out.extend(pair.1);
    }
}
/// The first address to accept wins. Another attempt joins whenever one fails
/// or 250 ms pass, as in RFC 8305.
pub async fn dial(
    list: Vec<SocketAddr>,
    reactor: Driver,
    keepalive: Option<Duration>,
) -> Result<Socket> {
    dial_with_delay(
        list,
        reactor,
        keepalive,
        DEFAULT_ATTEMPT_DELAY,
        &crate::SystemClock,
    )
    .await
}

pub(crate) async fn dial_with_delay(
    list: Vec<SocketAddr>,
    reactor: Driver,
    keepalive: Option<Duration>,
    delay: Duration,
    clock: &dyn Clock,
) -> Result<Socket> {
    type Attempt = Pin<Box<dyn Future<Output = io::Result<Socket>> + Send>>;
    let mut waiting = interleave(list).into_iter();
    let mut running: Vec<Attempt> = Vec::new();
    let mut timer: Option<crate::Sleep> = None;
    let mut next = true;
    let mut started = false;
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    std::future::poll_fn(|cx| {
        loop {
            let mut i = 0;
            while i < running.len() {
                match running[i].poll(cx) {
                    Poll::Ready(Ok(socket)) => return Poll::Ready(Ok(socket)),
                    Poll::Ready(Err(e)) => {
                        last = e;
                        next = true;
                        drop(running.swap_remove(i));
                    }
                    Poll::Pending => i += 1,
                }
            }
            if !next
                && timer
                    .as_mut()
                    .is_none_or(|timer| timer.poll(cx).is_pending())
            {
                return Poll::Pending;
            }
            next = false;
            timer = None;
            if let Some(addr) = waiting.next() {
                if std::mem::replace(&mut started, true) {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpAlternateAddress);
                }
                running.push(Box::pin(connect(addr, reactor, keepalive)));
                let deadline = crate::clock::after(clock.now_on(reactor), delay);
                timer = Some(clock.sleep_on(deadline, reactor));
            } else if running.is_empty() {
                let e = std::mem::replace(&mut last, io::ErrorKind::NotFound.into());
                return Poll::Ready(Err(e));
            }
        }
    })
    .await
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use super::*;
    use std::{net::TcpListener, time::Instant};
    #[test]
    fn a_dead_address_gives_way() {
        let live = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let live = live.local_addr().unwrap();
        futures_lite::future::block_on(async {
            let start = Instant::now();
            let s = dial(vec![dead, live], Driver::Blocking, None)
                .await
                .unwrap();
            assert_eq!(s.into_std().unwrap().peer_addr().unwrap(), live);
            assert!(start.elapsed() < Duration::from_secs(5));
            for list in [vec![dead], vec![]] {
                assert!(dial(list, Driver::Blocking, None).await.is_err());
            }
        });
        let a = |s: &str| s.parse().unwrap();
        assert_eq!(
            interleave(vec![
                a("[::1]:1"),
                a("[::2]:1"),
                a("1.1.1.1:1"),
                a("[::3]:1")
            ]),
            [a("[::1]:1"), a("1.1.1.1:1"), a("[::2]:1"), a("[::3]:1")]
        );
    }
    #[test]
    fn localhost_names_never_reach_dns() {
        let loopback: Vec<SocketAddr> =
            vec!["127.0.0.1:8".parse().unwrap(), "[::1]:8".parse().unwrap()];
        for name in ["localhost", "LocalHost.", "app.localhost", "a.b.localhost."] {
            let got = futures_lite::future::block_on(resolve(name, 8)).unwrap();
            assert_eq!(got, loopback, "{name}");
        }
        for name in ["localhost.example", "notlocalhost", "localhostx"] {
            assert!(
                straumr_http_core::grammar::Host::Name(name)
                    .loopback()
                    .is_none(),
                "{name}"
            );
        }
    }

    #[test]
    fn lookup_budget_is_shared_and_bypassed_for_loopback() {
        use futures_lite::future::{block_on, poll_once};
        let pool = DnsPool::new(std::num::NonZeroUsize::MIN);
        let clone = pool.clone();
        let _guard = pool.0.try_acquire().unwrap();
        assert!(block_on(poll_once(clone.resolve("example.invalid", 80))).is_none());
        assert_eq!(block_on(clone.resolve("localhost", 80)).unwrap().len(), 2);
    }
}
