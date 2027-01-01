//! The HTTP client beyond one small request at a time.
//!
//! * `http-body`, `http-decode` (`body`): one large transfer after another,
//!   down or up, plain or compressed.
//! * `http-callers`, `http-burst` (`callers`): many callers on one client,
//!   without a pause or in bursts.
//! * `http-cancel` (`cancel`): exchanges that end early, on either side.
//! * `http-fields` (`fields`): answers with many fields.
//! * `http-connect`, `http-client-new` (`connect`): new connections and new
//!   clients.
//! * `http-stale` (`stale`): requests on connections that the server closed.
//! * `http-client-peer` (`peer`): the origin of them all, which runs in a
//!   process of its own; not a bench.
//!
//! A workload is written once, as asynchronous code over [`Agent`], for both
//! drivers. With the blocking client nothing in it ever waits as a future does:
//! the calls block, so it runs to its end in one poll on the caller's own thread
//! ([`ready`]) and no executor is in the way.
//!
//! The client is [`straumr_http::Config::default`] but for what a workload
//! says. Its connector is [`Dialer`], `Direct` with counters around it. That
//! costs a call through a table and an addition for every read and write.

mod body;
mod callers;
mod cancel;
mod connect;
mod content;
mod fields;
mod heads;
mod peer;
mod peer_h1;
mod peer_h2;
mod stale;
mod stats;

use straumr_bench::wire::Transport;

use straumr_bench::wire::Version;

use crate::common::{Args, Failure, Outcome, Report};
use crate::process::{Process as Child, SpawnPeer as _};
use futures_lite::{AsyncRead, AsyncWrite};
use stats::{Snapshot, Span};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{ChildStdin, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};
use straumr_dial::{Connect, Connector, Direct, Duplex, HttpProtocol, Target, TlsPolicy};
use straumr_http::{
    BlockingClient, BlockingResponse, Client, Config, ProtocolPolicy, Request, Response, StatusCode,
};
use straumr_pki::RootCertStore;
use straumr_tls::{
    tls,
    tls::{SigningKey, Trust},
};
use tokio::sync::{Semaphore, watch};

#[path = "generated/http_client.rs"]
pub(crate) mod commands;

/// Longer than any run.
const LONG: Duration = crate::common::DISTANT;

/// How long the instrument waits for its peer.
fn reply_limit() -> Duration {
    crate::process::Step::Progress.limit()
}

/// Whole answers read in setup, so that the session is up, both ends have each
/// other's settings and the allocator has its free lists.
const WARMUP: u64 = 100;

use crate::runtime::Driver;

/// Runs a future that never has to wait, since what it calls blocks.
fn ready<F: Future>(work: F) -> F::Output {
    let work = std::pin::pin!(work);
    match work.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => unreachable!("a workload waits on the blocking driver"),
    }
}

/// Where the workloads run.
struct Engine {
    driver: Driver,
    runtime: Option<tokio::runtime::Runtime>,
}

/// Callers that have been started, and room for what they return. Most are joined in the
/// window, which should not have to make any.
struct Crew<T> {
    callers: Callers<T>,
    done: Vec<T>,
}

enum Callers<T> {
    Threads(Vec<std::thread::JoinHandle<T>>),
    Tasks(Vec<tokio::task::JoinHandle<T>>),
}

impl Engine {
    fn report(&self, report: &mut Report) {
        report.describe(field::DRIVER, self.driver.name());
        crate::runtime::observed(
            report,
            self.runtime
                .as_ref()
                .map_or(0, |rt| rt.metrics().num_workers()),
        );
    }

    fn new(driver: Driver) -> Result<Self, Failure> {
        let Some(mut builder) = driver.builder(crate::runtime::CLIENT_WORKERS) else {
            return Ok(Self {
                driver,
                runtime: None,
            });
        };
        let runtime = builder.enable_all().build();
        Ok(Self {
            driver,
            runtime: Some(runtime.map_err(|e| e.to_string())?),
        })
    }

    fn run<F: Future>(&self, work: F) -> F::Output {
        match &self.runtime {
            None => ready(work),
            Some(runtime) => runtime.block_on(work),
        }
    }

    /// Starts `n` callers, on a thread or as a task each.
    fn crew<T, F>(&self, n: usize, work: impl Fn(usize) -> F) -> Result<Crew<T>, Failure>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        let done = Vec::with_capacity(n);
        let callers = match &self.runtime {
            None => {
                let start = |i| {
                    let work = work(i);
                    std::thread::Builder::new()
                        .name(format!("caller-{i}"))
                        .spawn(move || ready(work))
                        .map_err(|e| format!("a caller's thread: {e}"))
                };
                Callers::Threads((0..n).map(start).collect::<Result<_, _>>()?)
            }
            Some(runtime) => Callers::Tasks((0..n).map(|i| runtime.spawn(work(i))).collect()),
        };
        Ok(Crew { callers, done })
    }

    fn join<T>(&self, crew: Crew<T>) -> Result<Vec<T>, Failure> {
        let Crew { callers, mut done } = crew;
        match callers {
            Callers::Threads(all) => {
                for caller in all {
                    done.push(caller.join().map_err(|_| "a caller panicked".to_owned())?);
                }
            }
            Callers::Tasks(all) => self.run(async {
                for caller in all {
                    done.push(caller.await.map_err(|e| format!("a caller: {e}"))?);
                }
                Ok::<(), Failure>(())
            })?,
        }
        Ok(done)
    }
}

/// Holds everybody until all are there.
enum Gate {
    Threads(std::sync::Barrier),
    Tasks(tokio::sync::Barrier),
}

impl Gate {
    fn new(driver: Driver, n: usize) -> Arc<Self> {
        Arc::new(if driver == Driver::Blocking {
            Self::Threads(std::sync::Barrier::new(n))
        } else {
            Self::Tasks(tokio::sync::Barrier::new(n))
        })
    }

    async fn pass(&self) {
        match self {
            Self::Threads(barrier) => {
                barrier.wait();
            }
            Self::Tasks(barrier) => {
                barrier.wait().await;
            }
        }
    }
}

/// The client under test.
#[derive(Clone)]
enum Agent {
    Blocking(BlockingClient),
    Tokio(Client),
}

enum Answer {
    Blocking(BlockingResponse),
    Tokio(Response),
}

impl Agent {
    fn new(driver: Driver, config: Config) -> Result<Self, Failure> {
        let client = match driver {
            Driver::Blocking => BlockingClient::try_new(config).map(Self::Blocking),
            Driver::TokioMulti | Driver::TokioCurrent => Client::try_tokio(config).map(Self::Tokio),
        };
        client.map_err(|e| format!("client: {}", straumr_proxy::WithCauses(&e)).into())
    }

    async fn send(&self, request: Request) -> straumr_http::Result<Answer> {
        match self {
            Self::Blocking(client) => client.send(request).map(Answer::Blocking),
            Self::Tokio(client) => client.send(request).await.map(Answer::Tokio),
        }
    }
}

impl Answer {
    fn response(&self) -> &Response {
        match self {
            Self::Blocking(response) => response,
            Self::Tokio(response) => response,
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Blocking(response) => response.read(buf),
            Self::Tokio(response) => tokio::io::AsyncReadExt::read(response, buf).await,
        }
    }

    async fn bytes(self) -> straumr_http::Result<Vec<u8>> {
        match self {
            Self::Blocking(response) => response.bytes(),
            Self::Tokio(response) => response.bytes().await,
        }
    }

    /// Refuses anything but a `200` over `wire`.
    fn check(&self, wire: Wire) -> Outcome {
        let response = self.response();
        if response.status != StatusCode::OK {
            return Err(format!("the peer answered {}", response.status).into());
        }
        if response.protocol != wire.protocol() {
            return Err(format!("the response came over {:?}", response.protocol).into());
        }
        if response.handshake.is_some() != wire.transport.encrypted() {
            return Err("TLS is not as it was asked for".to_owned().into());
        }
        Ok(())
    }

    /// Reads to the end and returns the length, each piece checked.
    async fn finish(&mut self, content: &content::Content, buf: &mut [u8]) -> Result<u64, Failure> {
        let mut at = 0;
        loop {
            let n = self
                .read(buf)
                .await
                .map_err(|e| format!("body: {}", straumr_proxy::WithCauses(&e)))?;
            if n == 0 {
                break;
            }
            content.check(at, buf.get(..n).unwrap_or_default())?;
            at += n as u64;
        }
        if at == content.len() {
            Ok(at)
        } else {
            Err(format!("a body of {at} bytes, not {}", content.len()).into())
        }
    }
}

// ---- what is spoken

#[derive(Clone, Copy, PartialEq, Eq)]
struct Wire {
    version: Version,
    transport: Transport,
}

impl Wire {
    /// `--protocol h1|h2 --tls no|yes`.
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        Ok(Self {
            version: Version::parse(args)?,
            transport: Transport::parse(args)?,
        })
    }

    fn policy(self) -> ProtocolPolicy {
        self.version.policy(self.transport)
    }
    fn protocol(self) -> HttpProtocol {
        self.version.protocol()
    }

    fn put(self, report: &mut Report) {
        report.describe(field::ASKED_PROTOCOL, self.version.name());
        report.describe(field::TLS, self.transport.name());
    }
}

/// The files of the server's identity.
struct Files {
    root: PathBuf,
    leaf: PathBuf,
    key: PathBuf,
}

impl Files {
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        Ok(Self {
            root: args.path("root")?,
            leaf: args.path("leaf")?,
            key: args.path("key")?,
        })
    }
}

/// The server's identity, for `localhost`, and the roots that trust it.
fn identity(
    root: &Path,
    leaf: &Path,
    key: &Path,
) -> Result<(tls::Identity, RootCertStore), Failure> {
    let der = straumr_bench::fixture::Fixture::Object.read(key)?;
    let parsed = PrivateKeyReadOptions::new()
        .read_der(&der)
        .map(|loaded| loaded.key)
        .map_err(|e| format!("{}: {e:?}", key.display()))?;
    let signer = match parsed {
        AnyPrivateKey::Rsa(k) => SigningKey::Rsa(k),
        AnyPrivateKey::Ecdsa(k) => SigningKey::Ecdsa(k),
        AnyPrivateKey::X25519(_) | AnyPrivateKey::MlDsa(_) => {
            return Err(format!("{}: not an RSA or ECDSA key", key.display()).into());
        }
    };
    let own = tls::Identity::new(
        vec![straumr_bench::fixture::Fixture::Object.read(leaf)?],
        signer,
    )
    .map_err(|e| format!("identity: {e:?}"))?;
    let mut roots = RootCertStore::new();
    roots
        .add_der(straumr_bench::fixture::Fixture::Object.read(root)?)
        .map_err(|e| format!("root certificate: {e:?}"))?;
    Ok((own, roots))
}

// ---- the peer process

struct Peer {
    child: Child,
    stdin: Option<ChildStdin>,
    port: u16,
    heads: String,
    snapshots: crate::process::Lines,
    gathered: watch::Receiver<u64>,
}

impl Peer {
    /// Starts `http-client-peer` with these arguments and waits until it
    /// listens. `files` is for a wire with TLS.
    fn start(wire: Wire, files: &Files, script: &[(&str, String)]) -> Result<Self, Failure> {
        let mut command = crate::process::Role::HttpClientPeer.command()?;
        command.args(["--protocol"]);
        command.arg(wire.version.name());
        if wire.transport.encrypted() {
            command.arg("--root").arg(&files.root);
            command.arg("--leaf").arg(&files.leaf);
            command.arg("--key").arg(&files.key);
        }
        for (name, value) in script {
            command.arg(format!("--{name}")).arg(value);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn_peer()
            .map_err(|e| crate::common::Class::Peer.error(format!("cannot start the peer: {e}")))?;
        let stdin = child.stdin.take();
        let (rounds, gathered) = watch::channel(0);
        let snapshots = child.lines(move |line| {
            if let Some(round) = line.strip_prefix("gathered ").and_then(|n| n.parse().ok()) {
                rounds.send_replace(round);
                return false;
            }
            true
        })?;
        // The child guard reaps even if the greeting fails.
        let line = snapshots.next("HTTP peer greeting", reply_limit())?;
        let (port, heads) = greeting(&line)?;
        Ok(Self {
            child,
            stdin,
            port,
            heads: heads.to_owned(),
            snapshots,
            gathered,
        })
    }

    /// The client must keep making progress while waiting for peer counters.
    async fn snapshot(&mut self, resets: u64, driver: Driver) -> Result<Snapshot, Failure> {
        let stdin = self.stdin.as_mut().ok_or("the peer has no stdin")?;
        writeln!(stdin, "snapshot {resets}").map_err(|e| format!("the peer: {e}"))?;
        let begun = Instant::now();
        loop {
            match self.snapshots.poll("HTTP peer counts")? {
                Some(line) => return Snapshot::parse(&line),
                None if begun.elapsed() < reply_limit() => {
                    driver.sleep(Duration::from_micros(200)).await;
                }
                None => return Err("timed out waiting for HTTP peer counts".into()),
            }
        }
    }

    fn url(&self, wire: Wire) -> String {
        let scheme = if wire.transport.encrypted() {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://localhost:{}/", self.port)
    }
}

impl Bench {
    fn finish(self) -> Outcome {
        drop(self.engine);
        drop(self.peer.stdin);
        self.peer.child.finish()
    }
}

// ---- the connector

/// The reads and writes of one connection that moved something, above TLS.
#[derive(Default)]
struct Io {
    reads: AtomicU64,
    writes: AtomicU64,
}

/// From the second dial on they are held back until there are permits.
struct Parking {
    permits: Semaphore,
    parked: AtomicU64,
}

#[derive(Default)]
struct Dials {
    begun: AtomicU64,
    connections: Mutex<Vec<Arc<Io>>>,
    parking: Option<Parking>,
}

/// The client's side of the counts, at one moment.
#[derive(Clone, Copy)]
struct Tally {
    dials: u64,
    reads: u64,
    writes: u64,
}

impl Dials {
    fn tally(&self) -> Tally {
        let connections = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let sum =
            |of: fn(&Io) -> &AtomicU64| connections.iter().map(|io| of(io).load(Relaxed)).sum();
        Tally {
            dials: self.begun.load(Relaxed),
            reads: sum(|io| &io.reads),
            writes: sum(|io| &io.writes),
        }
    }
}

impl Tally {
    fn since(self, before: Self) -> Self {
        Self {
            dials: self.dials - before.dials,
            reads: self.reads - before.reads,
            writes: self.writes - before.writes,
        }
    }

    fn put(self, report: &mut Report) {
        report.measure(field::WINDOW_DIALS, self.dials);
        report.measure(field::SOCKET_READS, self.reads);
        report.measure(field::SOCKET_WRITES, self.writes);
    }
}

/// `Direct`, which counts.
#[derive(Clone)]
struct Dialer {
    direct: Direct,
    dials: Arc<Dials>,
}

impl Connector for Dialer {
    fn check(&self) -> straumr_dial::ConnectResult<()> {
        self.direct.check()
    }

    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let before = self.dials.begun.fetch_add(1, Relaxed);
            if let Some(parking) = self.dials.parking.as_ref().filter(|_| before > 0) {
                parking.parked.fetch_add(1, Relaxed);
                // Never closed, so there is always a permit in the end.
                drop(parking.permits.acquire().await);
                parking.parked.fetch_sub(1, Relaxed);
            }
            let transport = self.direct.connect(target).await?;
            let counts = Arc::<Io>::default();
            let connections = &self.dials.connections;
            connections
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Arc::clone(&counts));
            Ok(transport.wrap(|io| Counted { io, counts }))
        })
    }
}

struct Counted {
    io: Box<dyn Duplex>,
    counts: Arc<Io>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(read, Poll::Ready(Ok(1..))) {
            self.counts.reads.fetch_add(1, Relaxed);
        }
        read
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut self.io).poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(1..))) {
            self.counts.writes.fetch_add(1, Relaxed);
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_close(cx)
    }
}

// ---- a client and its peer

/// What every workload with a peer has.
struct Bench {
    engine: Engine,
    wire: Wire,
    peer: Peer,
    url: String,
    dials: Arc<Dials>,
}

impl Bench {
    /// `park`: every dial but the first is held back until [`Self::release`].
    fn start(
        driver: Driver,
        wire: Wire,
        files: &Files,
        script: &[(&str, String)],
        park: bool,
    ) -> Result<Self, Failure> {
        let peer = Peer::start(wire, files, script)?;
        let parking = park.then(|| Parking {
            permits: Semaphore::new(0),
            parked: AtomicU64::new(0),
        });
        Ok(Self {
            engine: Engine::new(driver)?,
            wire,
            url: peer.url(wire),
            peer,
            dials: Arc::new(Dials {
                parking,
                ..Dials::default()
            }),
        })
    }

    /// The default configuration for this wire, with `localhost` pinned, no
    /// decoding, and the counting connector.
    fn config(&self, files: &Files) -> Result<Config, Failure> {
        let policy = if self.wire.transport.encrypted() {
            let (_, roots) = identity(&files.root, &files.leaf, &files.key)?;
            TlsPolicy::with_trust(Trust::roots(roots).map_err(|e| format!("roots: {e:?}"))?)
                .with_client_policy(crate::pki::load_client_policy())
                .map_err(|e| e.to_string())?
        } else {
            TlsPolicy::default()
        };
        let mut config = Config {
            protocol: self.wire.policy(),
            connector: Arc::new(Dialer {
                direct: Direct(policy),
                dials: Arc::clone(&self.dials),
            }),
            decode: false,
            ..Config::default()
        };
        let pin = ([127, 0, 0, 1], self.peer.port).into();
        config
            .addresses
            .insert("localhost", pin)
            .map_err(|error| error.to_string())?;
        Ok(config)
    }

    fn agent(&self, config: Config) -> Result<Agent, Failure> {
        Agent::new(self.engine.driver, config)
    }

    fn get(&self) -> Result<Request, Failure> {
        get(&self.url)
    }

    fn parked(&self) -> u64 {
        let parking = self.dials.parking.as_ref();
        parking.map_or(0, |parking| parking.parked.load(Relaxed))
    }

    fn release(&self) {
        if let Some(parking) = &self.dials.parking {
            parking.permits.add_permits(1024);
        }
    }

    fn put(&self, report: &mut Report) {
        self.engine.report(report);
        self.wire.put(report);
    }
}

fn get(url: &str) -> Result<Request, Failure> {
    Request::get(url)
        .build()
        .map_err(|e| format!("{url}: {e}").into())
}

/// The counts of a window, from both ends.
struct Edge {
    tally: Tally,
    snapshot: Snapshot,
}

impl Bench {
    fn edge(&mut self, resets: u64) -> Result<Edge, Failure> {
        let driver = self.engine.driver;
        let snapshot = self
            .engine
            .run(self.peer.snapshot(resets, driver))
            .map_err(|e| e.at(crate::common::Class::Peer))?;
        Ok(Edge {
            tally: self.dials.tally(),
            snapshot,
        })
    }

    /// Puts the client's counts, and returns the peer's.
    fn span(&self, from: &Edge, to: Edge, report: &mut Report) -> Result<Span, Failure> {
        to.tally.since(from.tally).put(report);
        let span = Span::new(&from.snapshot, to.snapshot)?;
        span.put_cpu(report)?;
        Ok(span)
    }
}

fn count(args: &mut Args, name: &str) -> Result<usize, Failure> {
    usize::try_from(args.u64(name)?).map_err(|e| e.to_string().into())
}

pub(crate) fn greeting(line: &str) -> Result<(u16, &str), Failure> {
    let invalid =
        || crate::common::Class::Peer.error(format!("invalid HTTP peer greeting {line:?}"));
    let (port, heads) = line
        .strip_prefix("port ")
        .and_then(|rest| rest.split_once(" heads "))
        .ok_or_else(invalid)?;
    let port = port.parse().ok().filter(|&n| n != 0).ok_or_else(invalid)?;
    if !heads
        .strip_prefix("fnv-")
        .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(invalid());
    }
    Ok((port, heads))
}
#[test]
fn origin_greeting_requires_a_port_and_digest() {
    assert!(greeting("port 1 heads fnv-0123456789abcdef").is_ok());
    for line in [
        "port 0 heads fnv-0123456789abcdef",
        "port 90 heads ",
        "port 90 heads fnv-0123456789abcdef trailing",
    ] {
        assert!(greeting(line).is_err());
    }
}
