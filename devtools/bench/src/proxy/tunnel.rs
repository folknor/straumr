//! `proxy-tunnel --path socket|direct|connect|memory|memory-tunnel --api
//! async|blocking|tokio --direction down|up --chunk BYTES --chunks N`: that many
//! bytes through one open connection, offered or asked for a chunk at a time.
//!
//! * `socket`: TCP without straumr-proxy: `straumr_proxy::straumr_dial::socket::Socket`,
//!   `TimedSocket` or tokio's `TcpStream`, whichever a caller of that interface
//!   would have in its place. `direct` and `connect` are a `Tunnel` or a
//!   `BlockingTunnel` around such a socket, without and with a proxy.
//! * `memory`: a stream that takes and gives whatever it is offered, at once and
//!   without touching it. `memory-tunnel` is the same one through a `Network`, as
//!   a `Tunnel`. A call is then hardly more than the way to the stream, and what
//!   the two differ by is what the tunnel puts in it. A blocking tunnel takes
//!   sockets only.
//!
//! The loop polls by itself and counts the calls, those that moved less than a
//! chunk, and those that had to wait. Over TCP an upload ends when the peer has
//! said how much it got. What the peer and the kernel do is most of the time
//! there: the memory paths are for the wrapper, and these for what is left of it.

use super::peer::Peer;
use super::support::through;
use crate::common::{Args, Failure, Outcome, Report};
use futures_lite::{AsyncRead, AsyncWrite, future::block_on};
use std::future::poll_fn;
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use straumr_bench::figure::field;
use straumr_dial::Driver;
use straumr_dial::socket::{DialContext, DialOptions, DialWaitObserver};
use straumr_proxy::{
    Cutoff, Dial, Dialling, Found, Looking, Lookup, Network, NetworkStream, ProxyConnector,
    Resolver, Route, SystemClock, Target, TimedSocket, WithCauses,
};

/// Bytes moved before the window.
const WARMUP: u64 = 1 << 30;

/// Takes and gives everything at once.
struct Memory;
impl Memory {
    /// How much a call moved. The optimizer must not know that it is all of it,
    /// or it needs no loop.
    fn moved(offered: usize) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(black_box(offered)))
    }
}
impl AsyncRead for Memory {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Self::moved(buf.len())
    }
}
impl AsyncWrite for Memory {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Self::moved(buf.len())
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl tokio::io::AsyncRead for Memory {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = ready!(Self::moved(buf.initialize_unfilled().len()))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl tokio::io::AsyncWrite for Memory {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Self::moved(buf.len())
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl Network for Memory {
    fn lookup(&self, _: Lookup) -> Looking {
        Looking::local(async { Ok(Found::ByName) })
    }
    fn connect(&self, _: Dial) -> Dialling {
        Dialling::local(async { Ok(NetworkStream::new(Self)) })
    }
}

/// One call, by whichever interface.
trait Calls {
    fn get(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    fn put(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
}

struct Futures<S>(S);
impl<S: AsyncRead + AsyncWrite + Unpin> Calls for Futures<S> {
    fn get(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
    fn put(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
}

struct Tokio<S>(S);
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Calls for Tokio<S> {
    fn get(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = tokio::io::ReadBuf::new(buf);
        ready!(Pin::new(&mut self.0).poll_read(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
    fn put(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
}

struct Blocking<S>(S);
impl<S: Read + Write> Calls for Blocking<S> {
    fn get(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(self.0.read(buf))
    }
    fn put(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(self.0.write(buf))
    }
}

/// What is to be moved, and how.
#[derive(Clone, Copy)]
struct Work {
    down: bool,
    chunk: usize,
    total: u64,
    /// Whether there is a peer to be told, and to answer.
    peer: bool,
}

#[derive(Default)]
struct Counts {
    calls: u64,
    partial: u64,
    pending: u64,
}

#[expect(clippy::needless_pass_by_value, reason = "map_err passes it by value")]
fn failed(e: io::Error) -> Failure {
    format!("the connection: {}", WithCauses(&e)).into()
}

async fn put_all(io: &mut impl Calls, mut bytes: &[u8]) -> Outcome {
    while !bytes.is_empty() {
        let n = poll_fn(|cx| io.put(cx, bytes)).await.map_err(failed)?;
        bytes = &bytes[n..];
    }
    Ok(())
}

/// The eight bytes that the peer answers with.
async fn answer(io: &mut impl Calls) -> Result<u64, Failure> {
    let mut said = [0; 8];
    let mut got = 0;
    while got < said.len() {
        let rest = &mut said[got..];
        match poll_fn(|cx| io.get(cx, rest)).await.map_err(failed)? {
            0 => return Err("the peer did not answer".to_owned().into()),
            n => got += n,
        }
    }
    Ok(u64::from_be_bytes(said))
}

/// Moves `total` bytes and has the peer confirm those that it got.
async fn transfer(io: &mut impl Calls, work: Work, total: u64) -> Result<Counts, Failure> {
    let mut buf = vec![b'x'; work.chunk];
    let mut counts = Counts::default();
    if work.peer {
        let what = if work.down { "DOWN" } else { "UP" };
        put_all(io, format!("{what} {total}\r\n").as_bytes()).await?;
    }
    let mut left = total;
    while left > 0 {
        let size = usize::try_from(left).unwrap_or(usize::MAX).min(work.chunk);
        let part = &mut buf[..size];
        let n = poll_fn(|cx| {
            let moved = if work.down {
                io.get(cx, part)
            } else {
                io.put(cx, part)
            };
            counts.pending += u64::from(moved.is_pending());
            moved
        })
        .await
        .map_err(failed)?;
        if n == 0 {
            return Err("the connection is over too soon".to_owned().into());
        }
        counts.calls += 1;
        counts.partial += u64::from(n < size);
        left -= n as u64;
    }
    if work.peer && !work.down && answer(io).await? != total {
        return Err("the peer got another number of bytes".to_owned().into());
    }
    Ok(counts)
}

/// The work on an open connection, which is the window.
async fn measure(
    io: &mut impl Calls,
    work: Work,
    setup: straumr_bench::window::Setup,
) -> Result<(Counts, straumr_bench::window::Closed), Failure> {
    // How large the kernel lets its buffers grow depends on what a connection has
    // done before. One that a proxy was asked for something on would be slower than
    // one that has only ever sent bulk data, whoever wraps it.
    transfer(io, work, work.total.min(WARMUP)).await?;
    let measuring = setup.open();
    let counts = transfer(io, work, work.total).await?;
    Ok((counts, measuring.close()))
}

/// The connector for a path, and where it is to go.
struct Way {
    connector: ProxyConnector,
    target: Target,
    /// The same as an address, for the paths without a connector.
    address: SocketAddr,
    path: String,
}

impl Way {
    fn is_bare(&self) -> bool {
        matches!(&*self.path, "socket" | "memory")
    }

    async fn over_async(
        &self,
        work: Work,
        setup: straumr_bench::window::Setup,
    ) -> Result<(Counts, straumr_bench::window::Closed), Failure> {
        if self.path == "memory" {
            return measure(&mut Futures(Memory), work, setup).await;
        }
        if self.is_bare() {
            let end = Cutoff::after(Arc::new(SystemClock), crate::process::Step::Drain.limit());
            let context = DialContext::new(DialOptions::default());
            let list = straumr_dial::socket::Addresses::try_from(vec![self.address])
                .map_err(|e| WithCauses(&e).to_string())?;
            let observer = DialWaitObserver::default();
            let socket = context.dial(list, Driver::Blocking, &end, &observer).await;
            let socket = socket.map_err(|e| WithCauses(&e).to_string())?;
            return measure(&mut Futures(socket), work, setup).await;
        }
        let tunnel = self.connector.connect(&self.target).await;
        let tunnel = tunnel.map_err(|e| WithCauses(&e).to_string())?;
        measure(&mut Futures(tunnel), work, setup).await
    }

    async fn over_tokio(
        &self,
        work: Work,
        setup: straumr_bench::window::Setup,
    ) -> Result<(Counts, straumr_bench::window::Closed), Failure> {
        if self.path == "memory" {
            return measure(&mut Tokio(Memory), work, setup).await;
        }
        if self.is_bare() {
            let socket = tokio::net::TcpStream::connect(self.address).await;
            let socket = socket.map_err(failed)?;
            #[expect(clippy::disallowed_methods, reason = "Linux takes it either way")]
            socket.set_nodelay(true).map_err(failed)?;
            return measure(&mut Tokio(socket), work, setup).await;
        }
        let tunnel = self.connector.connect_tokio(&self.target).await;
        let tunnel = tunnel.map_err(|e| WithCauses(&e).to_string())?;
        measure(&mut Tokio(tunnel), work, setup).await
    }

    fn over_blocking(
        &self,
        work: Work,
        setup: straumr_bench::window::Setup,
    ) -> Result<(Counts, straumr_bench::window::Closed), Failure> {
        if self.is_bare() {
            let socket = TcpStream::connect(self.address).map_err(failed)?;
            #[expect(clippy::disallowed_methods, reason = "Linux takes it either way")]
            socket.set_nodelay(true).map_err(failed)?;
            let socket = TimedSocket::new(socket).map_err(failed)?;
            return block_on(measure(&mut Blocking(socket), work, setup));
        }
        let tunnel = self.connector.connect_blocking(&self.target);
        let tunnel = tunnel.map_err(|e| WithCauses(&e).to_string())?;
        block_on(measure(&mut Blocking(tunnel), work, setup))
    }
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let path = args.string("path")?;
    let api = args.string("api")?;
    let direction = args.string("direction")?;
    let chunk = args.u64("chunk")?;
    let chunks = args.u64("chunks")?;
    let total = chunk
        .checked_mul(chunks)
        .filter(|total| *total > 0)
        .ok_or_else(|| args.reject("--chunks: no work, or too much"))?;
    let in_memory = path.starts_with("memory");

    args.finish()?;

    let mut peer = Peer::start(Duration::ZERO)?;
    let before = peer.counts()?;
    let routes = match &*path {
        "connect" => through(&format!("http://127.0.0.1:{}", peer.ports.proxy.0))?,
        "socket" | "direct" | "memory" | "memory-tunnel" => Route::Direct,
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    };
    let mut connector = ProxyConnector::new(Resolver::routes(vec![routes]));
    if in_memory {
        connector = connector.with_network(Arc::new(Memory));
    }
    let origin = peer.ports.origin.0;
    let way = Way {
        connector,
        target: Target::new("http", "127.0.0.1", origin).map_err(|e| e.to_string())?,
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, origin)),
        path,
    };
    let work = Work {
        down: direction == "down",
        chunk: usize::try_from(chunk).map_err(|e| e.to_string())?,
        total,
        peer: !in_memory,
    };
    let (counts, measured) = match &*api {
        "async" => block_on(way.over_async(work, setup))?,
        "blocking" => way.over_blocking(work, setup)?,
        "tokio-current" => crate::runtime::current()
            .enable_all()
            .build()
            .map_err(failed)?
            .block_on(way.over_tokio(work, setup))?,
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    };
    if !in_memory {
        // The warm-up and the window.
        let route = if way.path == "connect" {
            super::peer::Route::Connect
        } else {
            super::peer::Route::Direct
        };
        peer.counts()?.all_by(&before, route, 2)?;
    }
    peer.finish()?;
    let seconds = measured.duration().as_secs_f64();
    let finished = measured.finish(report);
    report.describe(field::PATH, way.path);
    report.describe(field::API, api);
    report.describe(field::DIRECTION, direction);
    report.measure(field::CHUNK, chunk);
    report.measure(field::CHUNKS, chunks);
    report.measure(field::DERIVED_BYTES, total);
    report.measure(field::CALLS, counts.calls);
    report.measure(field::PARTIAL_CALLS, counts.partial);
    report.measure(field::PENDING_POLLS, counts.pending);
    report.measure(field::NS_PER_CALL, seconds * 1e9 / counts.calls as f64);
    if !in_memory {
        report.measure(field::MB_PER_S, total as f64 / 1e6 / seconds);
    }
    Ok(finished)
}
