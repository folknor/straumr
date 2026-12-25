//! `tls-idle`: what one end of many established and idle connections holds.
//!
//! The measured process has one end of each. The other ends are in a process of
//! their own (`tls-idle-peer`, this binary started again), over a single Unix
//! socket that is its stdin. The connections use it one after the other, in
//! messages that say their length ([`Link`]), so none reads what is meant for
//! the next. An idle one has no socket, and what a kernel holds for one is
//! not in the figures.

use super::transport::{Adapter, Raw};
use super::{Identity, Options, client_config, failed, server_config};
use crate::alloc;
use crate::common::{
    Args, Failure, Markers, Outcome, Phases, Report, cpu_ticks, threads_with_prefix,
};
use std::cell::RefCell;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;
use straumr_tls::TlsStream;
use straumr_tls::tls::{ClientConfig, Connection, ProtocolVersion, ServerConfig};

const MAX_CONNECTIONS: u64 = 100_000;

/// One full record of plaintext.
const RECORD: usize = 16 * 1024;

/// What the peer is told, word for word.
const SHARED: [&str; 11] = [
    "side",
    "protocol",
    "client-auth",
    "history",
    "connections",
    "root",
    "leaf",
    "key",
    "client-root",
    "client-leaf",
    "client-key",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum History {
    None,
    Sent,
    Received,
    Both,
    Unread,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Driver {
    Blocking,
    Tokio,
}

/// What both processes know.
struct Shared {
    /// Whether the measured end is the client.
    client: bool,
    protocol: ProtocolVersion,
    client_auth: bool,
    history: History,
    connections: usize,
    identity: Identity,
}

impl Shared {
    fn take(args: &mut Args) -> Result<Self, Failure> {
        let client = args.choice("side", &["client", "server"])? == "client";
        let protocol = match args.choice("protocol", &["tls13", "tls12"])?.as_str() {
            "tls13" => ProtocolVersion::TLSv1_3,
            _ => ProtocolVersion::TLSv1_2,
        };
        let client_auth = args.choice("client-auth", &["no", "yes"])? == "yes";
        let histories = ["none", "sent", "received", "both", "unread"];
        let history = match args.choice("history", &histories)?.as_str() {
            "none" => History::None,
            "sent" => History::Sent,
            "received" => History::Received,
            "both" => History::Both,
            _ => History::Unread,
        };
        let connections = args.u64("connections")?;
        if !(4..=MAX_CONNECTIONS).contains(&connections) {
            return Err(format!(
                "--connections {connections}: 4 to {MAX_CONNECTIONS}"
            ));
        }
        let identity = Identity::from_args(args)?;
        if client_auth && identity.client.is_none() {
            return Err("--client-auth yes needs the client's identity".to_owned());
        }
        Ok(Self {
            client,
            protocol,
            client_auth,
            history,
            connections: usize::try_from(connections).map_err(|e| e.to_string())?,
            identity,
        })
    }

    fn end(&self, client: bool) -> Result<Config, Failure> {
        let versions = [self.protocol];
        let options = Options {
            versions: &versions,
            client_auth: self.client_auth,
            ..Options::default()
        };
        Ok(if client {
            Config::Client(client_config(&self.identity, &options, |b| b)?)
        } else {
            Config::Server(server_config(&self.identity, &options, |b| b)?)
        })
    }
}

enum Config {
    Client(ClientConfig),
    Server(ServerConfig),
}

impl Config {
    fn session(&self) -> io::Result<Connection> {
        match self {
            Self::Client(config) => Connection::client(config).map_err(io::Error::other),
            Self::Server(config) => Ok(Connection::server(config)),
        }
    }
}

// ---- the transport ----

/// The socket that all connections share.
struct Link {
    socket: UnixStream,
    /// The length, filled in at the flush, and what was written since the last.
    out: Vec<u8>,
    /// Of the message that is being read.
    left: usize,
}

type Shares = Rc<RefCell<Link>>;

impl Link {
    fn new(socket: UnixStream) -> Shares {
        Rc::new(RefCell::new(Self {
            socket,
            out: vec![0; 4],
            left: 0,
        }))
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            let mut length = [0; 4];
            self.socket.read_exact(&mut length)?;
            self.left = usize::try_from(u32::from_le_bytes(length)).map_err(io::Error::other)?;
        }
        let n = buf.len().min(self.left);
        let n = self.socket.read(&mut buf[..n])?;
        self.left -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        let length = u32::try_from(self.out.len() - 4).map_err(io::Error::other)?;
        if length > 0 {
            self.out[..4].copy_from_slice(&length.to_le_bytes());
            self.socket.write_all(&self.out)?;
            self.out.truncate(4);
        }
        Ok(())
    }
}

/// One connection's use of the socket.
struct Framed {
    link: Shares,
    /// Nothing comes in for now. No waker is kept, as a reactor would, so that one
    /// that is still there after the poll is held by the stream.
    parked: bool,
}

impl Raw for Framed {
    fn read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if self.parked {
            return Poll::Pending;
        }
        Poll::Ready(self.link.borrow_mut().read(buf))
    }
    fn write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.link.borrow_mut().out.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.link.borrow_mut().flush())
    }
}

type Tls = TlsStream<Adapter<Framed>>;

/// Opens the next connection, which waits in the socket.
fn open(driver: Driver, link: &Shares, config: &Config) -> io::Result<Tls> {
    if link.borrow().left != 0 {
        return Err(io::Error::other("the last connection left input behind"));
    }
    let io = Adapter(Framed {
        link: Rc::clone(link),
        parked: false,
    });
    match driver {
        Driver::Blocking => TlsStream::new(io, config.session()?),
        Driver::Tokio => super::data::drive(TlsStream::new_async(io, config.session()?)),
    }
}

fn write(driver: Driver, tls: &mut Tls, data: &[u8]) -> io::Result<()> {
    match driver {
        Driver::Blocking => {
            tls.write_all(data)?;
            tls.flush()
        }
        Driver::Tokio => super::data::drive(async {
            use tokio::io::AsyncWriteExt;
            AsyncWriteExt::write_all(tls, data).await?;
            AsyncWriteExt::flush(tls).await
        }),
    }
}

fn read(driver: Driver, tls: &mut Tls, data: &mut [u8]) -> io::Result<()> {
    match driver {
        Driver::Blocking => tls.read_exact(data),
        Driver::Tokio => super::data::drive(async {
            tokio::io::AsyncReadExt::read_exact(tls, data)
                .await
                .map(drop)
        }),
    }
}

// ---- the peer ----

/// `tls-idle-peer`: the other ends. Uses blocking streams throughout.
pub fn peer(args: &mut Args) -> Outcome {
    let shared = Shared::take(args)?;
    let config = shared.end(!shared.client)?;
    let socket = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("stdin: {e}"))?;
    let link = Link::new(UnixStream::from(socket));
    serve(&shared, &config, &link).map_err(|e| format!("the peer: {e}"))
}

fn serve(shared: &Shared, config: &Config, link: &Shares) -> io::Result<()> {
    let driver = Driver::Blocking;
    let mut buf = vec![7; RECORD];
    let mut held = Vec::with_capacity(shared.connections);
    // The first one is the warm-up.
    for i in 0..=shared.connections {
        let mut tls = open(driver, link, config)?;
        if matches!(shared.history, History::Sent | History::Both) {
            read(driver, &mut tls, &mut buf)?;
        }
        if !matches!(shared.history, History::None | History::Sent) {
            write(driver, &mut tls, &buf)?;
        }
        if i > 0 {
            held.push(tls);
        }
    }
    for mut tls in held {
        let mut byte = [0];
        read(driver, &mut tls, &mut byte)?;
        write(driver, &mut tls, &byte)?;
    }
    Ok(())
}

struct Peer {
    child: Child,
}

impl Peer {
    fn start(words: &[(&str, String)]) -> Result<(Self, Shares), Failure> {
        let (near, far) = UnixStream::pair().map_err(|e| e.to_string())?;
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
        let mut command = Command::new(exe);
        command.arg("tls-idle-peer");
        for (name, value) in words {
            command.arg(format!("--{name}")).arg(value);
        }
        let child = command
            // The marker FIFO is the measured child's alone.
            .env_remove("BROKKR_MARKER_FIFO")
            .stdin(Stdio::from(OwnedFd::from(far)))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start the peer: {e}"))?;
        Ok((Self { child }, Link::new(near)))
    }

    fn end(mut self) -> Outcome {
        let status = self.child.wait().map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("the peer failed: {status}"))
        }
    }
}

// ---- the measured end ----

/// The wakers of the pending reads.
#[derive(Default)]
struct Wakes {
    wakes: AtomicU64,
    alive: AtomicU64,
}

struct Tells(Arc<Wakes>);

impl Wake for Tells {
    fn wake(self: Arc<Self>) {
        self.0.wakes.fetch_add(1, Relaxed);
    }
}

impl Drop for Tells {
    fn drop(&mut self) {
        self.0.alive.fetch_sub(1, Relaxed);
    }
}

/// Resident memory in KiB, all of it and what is no file's.
#[derive(Clone, Copy)]
struct Resident {
    all: u64,
    anonymous: u64,
}

impl Resident {
    fn now() -> Result<Self, Failure> {
        let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
        let field = |name: &str| -> Result<u64, Failure> {
            let line = status.lines().find(|line| line.starts_with(name));
            let value = line.and_then(|line| line.split_whitespace().nth(1));
            let value = value.ok_or_else(|| format!("no {name}"))?;
            value.parse().map_err(|e| format!("{name} {value}: {e}"))
        };
        Ok(Self {
            all: field("VmRSS:")?,
            anonymous: field("RssAnon:")?,
        })
    }

    fn put(self, report: &mut Report, when: &str) {
        report.put(&format!("rss_{when}_kib"), self.all);
        report.put(&format!("anon_{when}_kib"), self.anonymous);
    }
}

struct Measured {
    driver: Driver,
    history: History,
    config: Config,
    link: Shares,
    buf: Vec<u8>,
}

impl Measured {
    /// One connection up to where it is idle.
    fn establish(&mut self) -> io::Result<Tls> {
        let driver = self.driver;
        let mut tls = open(driver, &self.link, &self.config)?;
        if matches!(self.history, History::Sent | History::Both) {
            write(driver, &mut tls, &self.buf)?;
        }
        match self.history {
            History::Received | History::Both => read(driver, &mut tls, &mut self.buf)?,
            History::Unread => read(driver, &mut tls, &mut self.buf[1..])?,
            History::None | History::Sent => {}
        }
        Ok(tls)
    }

    /// Polls for a read as a task that goes on waiting does. Whether that is
    /// pending.
    fn wait(&self, tls: &mut Tls, wakes: &Arc<Wakes>) -> io::Result<bool> {
        if self.driver == Driver::Blocking || self.history == History::Unread {
            return Ok(false);
        }
        tls.get_mut().0.parked = true;
        wakes.alive.fetch_add(1, Relaxed);
        let waker = Waker::from(Arc::new(Tells(Arc::clone(wakes))));
        let mut byte = [0];
        let mut byte = tokio::io::ReadBuf::new(&mut byte);
        let poll = tokio::io::AsyncRead::poll_read(
            Pin::new(tls),
            &mut Context::from_waker(&waker),
            &mut byte,
        );
        match poll {
            Poll::Pending => Ok(true),
            Poll::Ready(result) => {
                result?;
                Err(io::Error::other("an idle connection had something to read"))
            }
        }
    }

    /// Sends a byte and has it back.
    fn probe(&self, tls: &mut Tls) -> io::Result<()> {
        tls.get_mut().0.parked = false;
        let mut byte = [0];
        if self.history == History::Unread {
            read(self.driver, tls, &mut byte)?;
            if byte != [7] {
                return Err(io::Error::other("the byte left unread has changed"));
            }
        }
        write(self.driver, tls, &[42])?;
        read(self.driver, tls, &mut byte)?;
        if byte == [42] {
            Ok(())
        } else {
            Err(io::Error::other("the probe came back changed"))
        }
    }
}

fn size_of_chain(chain: Option<&straumr_tls::tls::CertChain>) -> usize {
    chain.map_or(0, |chain| chain.as_slice().iter().map(Vec::len).sum())
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver_name = args.choice("driver", &["blocking", "tokio"])?;
    let driver = if driver_name == "tokio" {
        Driver::Tokio
    } else {
        Driver::Blocking
    };
    let seconds = args.u64("seconds")?;
    if seconds == 0 {
        return Err("--seconds must be positive".to_owned());
    }
    let mut words = Vec::new();
    for name in SHARED.into_iter().chain(["extra"]) {
        if let Some(value) = args.optional(name) {
            words.push((name, value));
        }
    }
    let mut phases = Phases::start(markers);
    let shared = Shared::take(&mut Args::parse(
        &words
            .iter()
            .flat_map(|(name, value)| [format!("--{name}"), value.clone()])
            .collect::<Vec<_>>(),
    )?)?;
    let (peer, link) = Peer::start(&words)?;
    let mut measured = Measured {
        driver,
        history: shared.history,
        config: shared.end(shared.client)?,
        link,
        buf: vec![7; RECORD],
    };
    let count = shared.connections;
    // Written to, so that its pages are resident before the first connection.
    let mut held: Vec<Option<Tls>> = Vec::with_capacity(count);
    held.resize_with(count, || None);
    let slot_bytes = size_of::<Option<Tls>>();
    let warm = measured.establish().map_err(failed)?;
    if warm.connection().negotiated_version() != Some(shared.protocol) {
        return Err(format!(
            "negotiated {:?}",
            warm.connection().negotiated_version()
        ));
    }
    let received = size_of_chain(warm.connection().peer_certificates());
    let suite = warm.connection().negotiated_cipher_suite_name();
    drop(warm);
    let wakes = Arc::new(Wakes::default());
    let mut pending = 0u64;
    let before = Resident::now()?;
    let mut quarters = Vec::with_capacity(4);

    phases.open_window();
    markers.mark("ESTABLISH_START");
    for (i, slot) in held.iter_mut().enumerate() {
        let mut tls = measured.establish().map_err(failed)?;
        pending += u64::from(measured.wait(&mut tls, &wakes).map_err(failed)?);
        *slot = Some(tls);
        if (i + 1) * 4 / count > quarters.len() {
            quarters.push(Resident::now()?);
        }
    }
    markers.mark("ESTABLISH_END");
    let ticks = cpu_ticks()?;
    markers.mark("QUIET_START");
    std::thread::sleep(Duration::from_secs(seconds));
    markers.mark("QUIET_END");
    let ticks = cpu_ticks()? - ticks;
    phases.close_window();

    let after = Resident::now()?;
    let threads = threads_with_prefix("")?;
    let (woken, retained) = (wakes.wakes.load(Relaxed), wakes.alive.load(Relaxed));
    let mut live = 0u64;
    for tls in held.iter_mut().flatten() {
        measured.probe(tls).map_err(failed)?;
        live += 1;
    }
    if alloc::COUNTING {
        alloc::open_window();
    }
    held.iter_mut().for_each(|slot| *slot = None);
    if alloc::COUNTING {
        report.put("drop_retained_bytes", alloc::close_window().retained_bytes);
    }
    let dropped = Resident::now()?;
    peer.end()?;

    for (name, value) in &words {
        if matches!(*name, "side" | "protocol" | "client-auth" | "history") {
            report.put(&name.replace('-', "_"), value);
        }
    }
    report.put("driver", driver_name);
    report.put("suite", suite.unwrap_or("none"));
    report.put("connections", count);
    report.put("live_connections", live);
    report.put("quiet_s", seconds);
    report.put("quiet_cpu_ticks", ticks);
    report.put("threads", threads);
    report.put("reads_pending", pending);
    report.put("wakers_retained", retained);
    report.put("wakes", woken);
    report.put("received_chain_bytes", received);
    let sends = !shared.client || shared.client_auth;
    let own = if shared.client {
        shared.identity.client.as_ref()
    } else {
        Some(&shared.identity.server)
    };
    let sent: usize = own
        .filter(|_| sends)
        .map_or(0, |own| own.chain.iter().map(Vec::len).sum());
    report.put("sent_chain_bytes", sent);
    report.put("stream_bytes", size_of::<Tls>());
    report.put("slot_bytes", slot_bytes);
    before.put(report, "before");
    for (resident, when) in quarters
        .iter()
        .zip(["quarter", "half", "three_quarters", "all"])
    {
        resident.put(report, when);
    }
    after.put(report, "quiet");
    dropped.put(report, "dropped");
    phases.finish(report);
    Ok(())
}
