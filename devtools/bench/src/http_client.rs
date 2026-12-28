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

use crate::common::{Args, Failure, Markers, Outcome, Report, read_fixture};
use crate::network;
use futures_lite::{AsyncRead, AsyncWrite};
use stats::{Snapshot, Span};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};
use straumr_http::{
    BlockingClient, BlockingResponse, Client, Config, Connect, Connector, Direct, Duplex, Protocol,
    ProtocolPolicy, Request, Response, StatusCode, Target, TlsPolicy, Url,
};
use straumr_tls::tls::{self, RootCertStore, SigningKey, Trust};
use tokio::sync::{Semaphore, watch};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    let bench = match name {
        "http-body" => body::run,
        "http-decode" => body::decode,
        "http-callers" => callers::run,
        "http-burst" => callers::burst,
        "http-cancel" => cancel::run,
        "http-fields" => fields::run,
        "http-connect" => connect::run,
        "http-stale" => stale::run,
        // It has no connections.
        "http-client-new" => return Some(connect::create(args, report, markers)),
        // It is in the network of the bench that started it.
        "http-client-peer" => return Some(peer::run(args)),
        _ => return None,
    };
    Some(network::own().and_then(|()| bench(args, report, markers)))
}

/// Longer than any run.
const LONG: Duration = Duration::from_secs(24 * 3600);

/// How long the instrument waits for its peer.
const PATIENCE: Duration = Duration::from_secs(60);

/// Whole answers read in setup, so that the session is up, both ends have each
/// other's settings and the allocator has its free lists.
const WARMUP: u64 = 100;

// ---- the two drivers

#[derive(Clone, Copy, PartialEq, Eq)]
enum Driver {
    Blocking,
    /// A runtime with four worker threads.
    Tokio,
    /// A runtime on one thread.
    TokioCurrent,
}

impl Driver {
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        let choice = args.choice("driver", &["blocking", "tokio", "tokio-current"])?;
        Ok(match choice.as_str() {
            "blocking" => Self::Blocking,
            "tokio" => Self::Tokio,
            _ => Self::TokioCurrent,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Blocking => "blocking",
            Self::Tokio => "tokio",
            Self::TokioCurrent => "tokio-current",
        }
    }

    async fn sleep(self, time: Duration) {
        if self == Self::Blocking {
            std::thread::sleep(time);
        } else {
            tokio::time::sleep(time).await;
        }
    }
}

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

/// Callers that have been started.
enum Crew<T> {
    Threads(Vec<std::thread::JoinHandle<T>>),
    Tasks(Vec<tokio::task::JoinHandle<T>>),
}

impl Engine {
    fn new(driver: Driver) -> Result<Self, Failure> {
        let mut builder = match driver {
            Driver::Blocking => {
                return Ok(Self {
                    driver,
                    runtime: None,
                });
            }
            Driver::Tokio => tokio::runtime::Builder::new_multi_thread(),
            Driver::TokioCurrent => tokio::runtime::Builder::new_current_thread(),
        };
        let runtime = builder.worker_threads(4).enable_all().build();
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
        let Some(runtime) = &self.runtime else {
            let start = |i| {
                let work = work(i);
                std::thread::Builder::new()
                    .name(format!("caller-{i}"))
                    .spawn(move || ready(work))
                    .map_err(|e| format!("a caller's thread: {e}"))
            };
            return Ok(Crew::Threads((0..n).map(start).collect::<Result<_, _>>()?));
        };
        Ok(Crew::Tasks(
            (0..n).map(|i| runtime.spawn(work(i))).collect(),
        ))
    }

    fn join<T>(&self, crew: Crew<T>) -> Result<Vec<T>, Failure> {
        match crew {
            Crew::Threads(all) => all
                .into_iter()
                .map(|caller| caller.join().map_err(|_| "a caller panicked".to_owned()))
                .collect(),
            Crew::Tasks(all) => self.run(async {
                let mut done = Vec::with_capacity(all.len());
                for caller in all {
                    done.push(caller.await.map_err(|e| format!("a caller: {e}"))?);
                }
                Ok(done)
            }),
        }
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
            Driver::Tokio | Driver::TokioCurrent => Client::try_tokio(config).map(Self::Tokio),
        };
        client.map_err(|e| format!("client: {e}"))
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
            return Err(format!("the peer answered {}", response.status));
        }
        if response.protocol != wire.protocol() {
            return Err(format!("the response came over {:?}", response.protocol));
        }
        if response.handshake.is_some() != wire.tls {
            return Err("TLS is not as it was asked for".to_owned());
        }
        Ok(())
    }

    /// Reads to the end and returns the length, each piece checked.
    async fn finish(&mut self, content: &content::Content, buf: &mut [u8]) -> Result<u64, Failure> {
        let mut at = 0;
        loop {
            let n = self.read(buf).await.map_err(|e| format!("body: {e}"))?;
            if n == 0 {
                break;
            }
            content.check(at, buf.get(..n).unwrap_or_default())?;
            at += n as u64;
        }
        if at == content.len() {
            Ok(at)
        } else {
            Err(format!("a body of {at} bytes, not {}", content.len()))
        }
    }
}

// ---- what is spoken

#[derive(Clone, Copy, PartialEq, Eq)]
struct Wire {
    h2: bool,
    tls: bool,
}

impl Wire {
    /// `--protocol h1|h2 --tls no|yes`.
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        Ok(Self {
            h2: args.choice("protocol", &["h1", "h2"])? == "h2",
            tls: args.choice("tls", &["no", "yes"])? == "yes",
        })
    }

    fn policy(self) -> ProtocolPolicy {
        match (self.h2, self.tls) {
            (false, _) => ProtocolPolicy::Http1,
            (true, true) => ProtocolPolicy::NegotiateHttp2OverTls,
            (true, false) => ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        }
    }

    fn protocol(self) -> Protocol {
        if self.h2 {
            Protocol::Http2
        } else {
            Protocol::Http1
        }
    }

    fn put(self, report: &mut Report) {
        report.put("protocol", if self.h2 { "h2" } else { "h1" });
        report.put("tls", if self.tls { "yes" } else { "no" });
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
    let der = read_fixture(key)?;
    let parsed = AnyPrivateKey::from_pkcs8_der(&der, PrivateKeyReadOptions::new())
        .map_err(|e| format!("{}: {e:?}", key.display()))?;
    let signer = match parsed {
        AnyPrivateKey::Rsa(k) => SigningKey::Rsa(k),
        AnyPrivateKey::Ecdsa(k) => SigningKey::Ecdsa(k),
        AnyPrivateKey::X25519(_) | AnyPrivateKey::MlDsa(_) => {
            return Err(format!("{}: not an RSA or ECDSA key", key.display()));
        }
    };
    let own = tls::Identity::new(vec![read_fixture(leaf)?], signer)
        .map_err(|e| format!("identity: {e:?}"))?;
    let mut roots = RootCertStore::new();
    roots
        .add_der(read_fixture(root)?)
        .map_err(|e| format!("root certificate: {e:?}"))?;
    Ok((own, roots))
}

// ---- the peer process

struct Peer {
    child: Child,
    stdin: Option<ChildStdin>,
    port: u16,
    heads: String,
    snapshots: mpsc::Receiver<String>,
    gathered: watch::Receiver<u64>,
}

impl Peer {
    /// Starts `http-client-peer` with these arguments and waits until it
    /// listens. `files` is for a wire with TLS.
    fn start(wire: Wire, files: &Files, script: &[(&str, String)]) -> Result<Self, Failure> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
        let mut command = Command::new(exe);
        command.args(["http-client-peer", "--protocol"]);
        command.arg(if wire.h2 { "h2" } else { "h1" });
        if wire.tls {
            command.arg("--root").arg(&files.root);
            command.arg("--leaf").arg(&files.leaf);
            command.arg("--key").arg(&files.key);
        }
        for (name, value) in script {
            command.arg(format!("--{name}")).arg(value);
        }
        let mut child = command
            // The marker FIFO is the measured child's alone.
            .env_remove("BROKKR_MARKER_FIFO")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start the peer: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or("the peer has no stdout")?;
        let (lines, snapshots) = mpsc::channel();
        let (rounds, gathered) = watch::channel(0);
        std::thread::Builder::new()
            .name("peer-lines".to_owned())
            .spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    let round = line.strip_prefix("gathered ").and_then(|n| n.parse().ok());
                    match round {
                        Some(round) => {
                            rounds.send_replace(round);
                        }
                        // Nobody asks any more once the peer is dropped.
                        None if lines.send(line).is_err() => return,
                        None => {}
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        // Made first, so that its drop reaps the child if that never listens.
        let mut peer = Self {
            child,
            stdin,
            port: 0,
            heads: String::new(),
            snapshots,
            gathered,
        };
        let line = peer.line()?;
        let mut words = line.split(' ');
        (peer.port, peer.heads) = match (words.next(), words.next(), words.next(), words.next()) {
            (Some("port"), Some(port), Some("heads"), Some(heads)) => (
                port.parse().map_err(|e| format!("{line:?}: {e}"))?,
                heads.to_owned(),
            ),
            _ => return Err(format!("the peer said {line:?}, not its port")),
        };
        Ok(peer)
    }

    fn line(&self) -> Result<String, Failure> {
        let line = self.snapshots.recv_timeout(PATIENCE);
        line.map_err(|_| "the peer says nothing".to_owned())
    }

    /// What the peer has counted, once it has read `resets` resets altogether.
    /// The client has to run meanwhile, so nothing here blocks a runtime.
    async fn snapshot(&mut self, resets: u64, driver: Driver) -> Result<Snapshot, Failure> {
        let stdin = self.stdin.as_mut().ok_or("the peer has no stdin")?;
        writeln!(stdin, "snapshot {resets}").map_err(|e| format!("the peer: {e}"))?;
        let begun = Instant::now();
        loop {
            match self.snapshots.try_recv() {
                Ok(line) => return Snapshot::parse(&line),
                Err(mpsc::TryRecvError::Empty) if begun.elapsed() < PATIENCE => {
                    driver.sleep(Duration::from_micros(200)).await;
                }
                Err(_) => return Err("the peer gives no counts".to_owned()),
            }
        }
    }

    fn url(&self, wire: Wire) -> String {
        let scheme = if wire.tls { "https" } else { "http" };
        format!("{scheme}://localhost:{}/", self.port)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Err(e) = self.child.wait() {
            eprintln!("note: the peer could not be reaped: {e}");
        }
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
        report.put("window_dials", self.dials);
        report.put("socket_reads", self.reads);
        report.put("socket_writes", self.writes);
    }
}

/// `Direct`, which counts.
#[derive(Clone)]
struct Dialer {
    direct: Direct,
    dials: Arc<Dials>,
}

impl Connector for Dialer {
    fn check(&self) -> straumr_http::Result<()> {
        self.direct.check()
    }

    fn path_dependent(&self, url: &Url) -> bool {
        self.direct.path_dependent(url)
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
            let mut transport = self.direct.connect(target).await?;
            let counts = Arc::<Io>::default();
            let connections = &self.dials.connections;
            connections
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Arc::clone(&counts));
            transport.io = Box::new(Counted {
                io: transport.io,
                counts,
            });
            Ok(transport)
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
        let policy = if self.wire.tls {
            let (_, roots) = identity(&files.root, &files.leaf, &files.key)?;
            TlsPolicy::with_trust(Trust::roots(roots).map_err(|e| format!("roots: {e:?}"))?)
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
        config.addresses.insert("localhost".to_owned(), pin);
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
        report.put("driver", self.engine.driver.name());
        self.wire.put(report);
    }
}

fn get(url: &str) -> Result<Request, Failure> {
    Request::get(url).map_err(|e| format!("{url}: {e}"))
}

/// The counts of a window, from both ends.
struct Edge {
    tally: Tally,
    snapshot: Snapshot,
}

impl Bench {
    fn edge(&mut self, resets: u64) -> Result<Edge, Failure> {
        let driver = self.engine.driver;
        let snapshot = self.engine.run(self.peer.snapshot(resets, driver))?;
        Ok(Edge {
            tally: self.dials.tally(),
            snapshot,
        })
    }

    /// Puts the client's counts, and returns the peer's.
    fn span(&self, from: Edge, to: Edge, report: &mut Report) -> Span {
        to.tally.since(from.tally).put(report);
        let span = Span {
            from: from.snapshot,
            to: to.snapshot,
        };
        span.put_cpu(report);
        span
    }
}

/// A positive number no larger than `most`, as a count of things in memory.
fn count(args: &mut Args, name: &str, most: u64) -> Result<usize, Failure> {
    let n = args.u64(name)?;
    if n == 0 || n > most {
        return Err(format!("--{name} {n}: expected 1 to {most}"));
    }
    usize::try_from(n).map_err(|e| e.to_string())
}
