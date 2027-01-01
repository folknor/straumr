//! `server-idle --server blocking|tokio|callback --state STATE --protocol h1|h2
//! --connections N --seconds S`: what N connections cost a server that has
//! nothing to do for any of them, over a fixed observation.
//!
//! The server runs in this process, and its clients in one of their own
//! (`server-idle-peer`, this binary again), so resident memory, threads, CPU time
//! and context switches here are the server's, beside one thread that sleeps and
//! one that waits for the peer's next line. The states:
//!
//! * `idle`: kept alive between two requests.
//! * `async`: in a handler that awaits.
//! * `sync`: in a synchronous one, in `ContextInfo::wait_stop`, or in
//!   `blocking::Context::wait` on the callback server.
//! * `watched`: the same on a callback server that looks for clients that leave.
//! * `session`: parked in `Reply::session` between two messages.
//! * `stalled`: in the middle of a reply, on a Unix socket, to a client that has
//!   stopped reading.
//!
//! The order: one connection that comes and goes warms the server up, and the
//! baseline is taken. Then all connections are made, those that rest go through a
//! second round of exchanges, whatever is given back after a time gets that time,
//! and the window opens. Nothing is read from `/proc` inside it.
//!
//! What proves the state: a handler, session or source counts itself in and out.
//! All of them are in and none is out at both ends of the window, sources give
//! nothing between the two, and afterwards every client gets the rest of its reply,
//! or another one, on the connection it had all along.

mod peer;
use peer::peer;
use straumr_bench::figure::field;

use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, millis};
use crate::process::{Process as Child, SpawnPeer as _};
use futures_lite::AsyncRead;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpListener;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener};
use std::pin::Pin;
use std::process::{ChildStdin, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use straumr_bench::alloc;
use straumr_bench::procfs::{cpu_ticks, resident_kib};
use straumr_server::blocking::{self as callback, Decision, ReplySender, Wait};
use straumr_server::web::blocking::{Event, Next};
use straumr_server::web::{App, Config, Http2, Reply, blocking, runtime};
use straumr_server::{
    Admission, BodyLimit, ExchangeConfig, FinalStatus, HeadTimeouts, Method, Response,
};

/// Beyond every run, so that no time of the server's own ends a wait.
const DAY: Duration = crate::common::DISTANT;
/// `worker_idle_timeout`, so that no thread of a pool ends inside the window.
const WORKER_IDLE: Duration = Duration::from_secs(1);
/// From the last exchange to the warm sample: the threads that made it are gone.
const HELD: Duration = Duration::from_millis(2500);
/// From there to the window: whatever goes after a time goes, and then the threads that saw to
/// that.
const SETTLE: Duration = Duration::from_millis(4500);
/// For the server to be rid of the first connection, and at most for its thread.
const RETIRE: Duration = Duration::from_secs(2);
/// What any one step may take before the run fails.
fn step_limit() -> Duration {
    crate::process::Step::Start.limit()
}
/// How much longer than asked for the observation may last.
const TOLERANCE: Duration = Duration::from_secs(1);

/// The body of an ordinary reply, streamed, so that the buffers of a connection
/// have been in use.
const ORDINARY: usize = 16 * 1024;
/// That of a reply to a reader that stops: several times what a Unix socket takes.
const STALLED: usize = 1024 * 1024;
/// What a handler that has waited answers.
const DONE: &[u8] = b"done";

const PROTOCOL: &str = "bench-echo";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Blocking,
    Tokio,
    Callback,
}
const KINDS: &[(&str, Kind)] = &[
    ("blocking", Kind::Blocking),
    ("tokio-current", Kind::Tokio),
    ("callback", Kind::Callback),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Async,
    Sync,
    Watched,
    Session,
    Stalled,
}
const STATES: &[(&str, State)] = &[
    ("idle", State::Idle),
    ("async", State::Async),
    ("sync", State::Sync),
    ("watched", State::Watched),
    ("session", State::Session),
    ("stalled", State::Stalled),
];
impl State {
    /// Between two exchanges, rather than in the middle of one.
    fn rests(self) -> bool {
        matches!(self, Self::Idle | Self::Session)
    }
}

/// One of a table of names.
fn named<T: Copy>(args: &mut Args, name: &str, table: &[(&str, T)]) -> Result<T, Failure> {
    let given = args.string(name)?;
    table
        .iter()
        .find_map(|(known, value)| (*known == given).then_some(*value))
        .ok_or_else(|| args.reject(format!("--{name} {given:?}: no such one")))
}
fn name_of<T: PartialEq>(table: &[(&'static str, T)], value: &T) -> &'static str {
    let found = table.iter().find(|(_, known)| known == value);
    found.map_or("", |(name, _)| name)
}

#[derive(Clone, Copy)]
struct Plan {
    server: Kind,
    state: State,
    h2: bool,
    connections: usize,
}
impl Plan {
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        Ok(Self {
            server: named(args, "server", KINDS)?,
            state: named(args, "state", STATES)?,
            h2: args.string("protocol")? == "h2",
            connections: usize::try_from(args.u64("connections")?).map_err(|e| e.to_string())?,
        })
    }
    /// Room for all connections, so that none has to make way for another.
    fn places(self) -> usize {
        self.connections + 16
    }
    fn admission(self) -> Admission {
        Admission {
            max_connections: self.places(),
            // Longer than the clients have for the replies that a stop releases.
            drain_timeout: straumr_base::time::Timeout::After(step_limit() * 2),
            ..Admission::default()
        }
    }
    fn protocol(self) -> &'static str {
        if self.h2 { "h2" } else { "h1" }
    }
}

#[path = "../generated/server_idle.rs"]
mod commands;

/// This bench's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    commands::run(name, args, report, markers)
}

/// Byte `at` of every long body. The period is no power of two, so a block that is
/// lost or sent twice shows.
fn pattern(at: usize) -> u8 {
    u8::try_from(at % 251).unwrap_or_default()
}

// The server's side.

/// What the handlers know together.
#[derive(Default)]
struct Shared {
    /// Every connection that has made a request.
    ids: Mutex<BTreeSet<straumr_server::ConnectionId>>,
    requests: AtomicUsize,
    /// Handlers, sessions and sources that have begun to wait, those that are over,
    /// and those of them that ended as they should.
    entered: AtomicUsize,
    left: AtomicUsize,
    good: AtomicUsize,
    /// How much each source of a stalled reply has given.
    given: Mutex<Vec<Arc<AtomicUsize>>>,
    /// What the waits of the callback server end with.
    replies: Mutex<Vec<ReplySender<()>>>,
    release: tokio::sync::watch::Sender<bool>,
}
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
impl Shared {
    fn request(&self, id: Option<straumr_server::ConnectionId>) {
        let id = id.expect("accepted by the server");
        let _new = lock(&self.ids).insert(id);
        let _before = self.requests.fetch_add(1, SeqCst);
    }
    fn counts(&self) -> (usize, usize) {
        (self.entered.load(SeqCst), self.left.load(SeqCst))
    }
    fn progress(&self) -> Vec<usize> {
        let given = lock(&self.given);
        given.iter().map(|given| given.load(SeqCst)).collect()
    }
}

/// Counts a wait from here until this is dropped, however that comes about.
struct Inside {
    shared: Arc<Shared>,
    good: bool,
}
impl Inside {
    fn enter(shared: &Arc<Shared>) -> Self {
        let _before = shared.entered.fetch_add(1, SeqCst);
        Self {
            shared: Arc::clone(shared),
            good: false,
        }
    }
    /// It ends as it should. A closure that calls this has all of it, where one that
    /// set the field would take a copy of that alone.
    fn well(&mut self) {
        self.good = true;
    }
}
impl Drop for Inside {
    fn drop(&mut self) {
        if self.good {
            let _before = self.shared.good.fetch_add(1, SeqCst);
        }
        let _before = self.shared.left.fetch_add(1, SeqCst);
    }
}

/// A body that is there at once, and knows how much of it was taken.
struct Source {
    given: Arc<AtomicUsize>,
    len: usize,
    /// None for an ordinary reply, and until the first read.
    inside: Option<Inside>,
    shared: Option<Arc<Shared>>,
}
impl Source {
    fn ordinary() -> Self {
        Self {
            given: Arc::default(),
            len: ORDINARY,
            inside: None,
            shared: None,
        }
    }
    fn counted(shared: &Arc<Shared>) -> Self {
        let given = Arc::default();
        lock(&shared.given).push(Arc::clone(&given));
        Self {
            given,
            len: STALLED,
            inside: None,
            shared: Some(Arc::clone(shared)),
        }
    }
    fn reply(self) -> Reply {
        let len = self.len as u64;
        Reply::stream(FinalStatus::OK, Some(len), self)
    }
}
impl AsyncRead for Source {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(shared) = self.shared.take() {
            self.inside = Some(Inside::enter(&shared));
        }
        let at = self.given.load(SeqCst);
        let n = buf.len().min(self.len - at);
        for (offset, byte) in buf.iter_mut().take(n).enumerate() {
            *byte = pattern(at + offset);
        }
        self.given.store(at + n, SeqCst);
        if at + n == self.len
            && let Some(inside) = &mut self.inside
        {
            inside.well();
        }
        Poll::Ready(Ok(n))
    }
}

fn done() -> Response {
    Response::new(FinalStatus::OK).body(DONE)
}

fn app(plan: Plan, shared: &Arc<Shared>) -> App {
    let mut app = App::default();
    app.max_workers(plan.places());
    let all = Arc::clone(shared);
    app.route(Method::GET, "/", BodyLimit(0), move |req| {
        all.request(req.info().connection.id);
        async { Source::ordinary().reply() }
    });
    let all = Arc::clone(shared);
    match plan.state {
        State::Async => {
            app.route(Method::GET, "/wait", BodyLimit(0), move |req| {
                all.request(req.info().connection.id);
                let all = Arc::clone(&all);
                async move {
                    // Before it counts as waiting, so that no release is missed.
                    let mut release = all.release.subscribe();
                    let mut inside = Inside::enter(&all);
                    inside.good = release.wait_for(|released| *released).await.is_ok();
                    done()
                }
            });
        }
        State::Sync => {
            app.blocking_route(Method::GET, "/wait", BodyLimit(0), move |req| {
                all.request(req.info().connection.id);
                let mut inside = Inside::enter(&all);
                inside.good = req.info().wait_stop(DAY);
                done()
            });
        }
        State::Stalled => {
            app.route(Method::GET, "/wait", BodyLimit(0), move |req| {
                all.request(req.info().connection.id);
                let reply = Source::counted(&all).reply();
                async { reply }
            });
        }
        State::Session => {
            app.blocking_route(Method::GET, "/session", BodyLimit(0), move |req| {
                all.request(req.info().connection.id);
                session(&all)
            });
        }
        State::Idle | State::Watched => {}
    }
    app
}

/// Echoes what comes, as a WebSocket without its frames would.
fn session(shared: &Arc<Shared>) -> Reply {
    let shared = Arc::clone(shared);
    Reply::session(Response::switching_protocols(PROTOCOL), move |up, _| {
        let mut stream = up.stream;
        stream.write_all(&up.leftover)?;
        let mut inside = Inside::enter(&shared);
        Ok(move |event: Event| {
            if event == Event::Stopping {
                return Ok(Next::Close);
            }
            let mut buf = [0; 256];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => {
                        inside.well();
                        return Ok(Next::Close);
                    }
                    Ok(n) => stream.write_all(buf.get(..n).unwrap_or_default())?,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Next::Wait),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        })
    })
}

fn web_config(plan: Plan) -> Config {
    let mut config = Config::default();
    config.exchange.head_timeouts = patient();
    config.transport.write_timeout = straumr_base::time::Timeout::After(DAY);
    config.http2 = Some(Http2::default().with_prior_knowledge(plan.h2));
    config
}
fn patient() -> HeadTimeouts {
    HeadTimeouts {
        head: straumr_base::time::Timeout::After(DAY),
        idle: Some(straumr_base::time::Timeout::After(DAY)),
    }
}

/// The server, on a thread of its own.
struct Running {
    /// How a client finds it: an address, or `@` and an abstract name.
    address: String,
    stop: Option<Box<dyn FnOnce()>>,
    thread: JoinHandle<io::Result<()>>,
}

enum Door {
    Tcp(TcpListener),
    Unix(UnixListener),
}
impl Door {
    fn open(plan: Plan) -> io::Result<(Self, String)> {
        if plan.state == State::Stalled {
            // No file is left behind, and no path is too long.
            let name = format!("straumr-bench-idle-{}", std::process::id());
            let listener = UnixListener::bind_addr(&UnixAddr::from_abstract_name(&name)?)?;
            return Ok((Self::Unix(listener), format!("@{name}")));
        }
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?.to_string();
        Ok((Self::Tcp(listener), address))
    }
}

impl Running {
    fn start(plan: Plan, shared: &Arc<Shared>) -> io::Result<Self> {
        let (door, address) = Door::open(plan)?;
        let (stop, thread) = match plan.server {
            Kind::Blocking => Self::blocking(plan, shared, door)?,
            Kind::Tokio => Self::tokio(plan, shared, door)?,
            Kind::Callback => Self::callback(plan, shared, door)?,
        };
        Ok(Self {
            address,
            stop: Some(stop),
            thread,
        })
    }

    fn blocking(plan: Plan, shared: &Arc<Shared>, door: Door) -> io::Result<Started> {
        let mut server = blocking::Server::new(app(plan, shared));
        server.config = web_config(plan);
        server.admission = plan.admission();
        server.worker_idle_timeout = straumr_base::time::Timeout::After(WORKER_IDLE);
        let server = match door {
            Door::Tcp(listener) => server.tcp(listener),
            Door::Unix(listener) => server.unix(listener),
        };
        let handle = server.shutdown_handle();
        let thread = thread().spawn(move || server.serve().map(drop))?;
        Ok((Box::new(move || handle.shutdown()), thread))
    }

    fn tokio(plan: Plan, shared: &Arc<Shared>, door: Door) -> io::Result<Started> {
        let mut server = runtime::Server::new(app(plan, shared));
        server.config = web_config(plan);
        server.admission = plan.admission();
        server.worker_idle_timeout = straumr_base::time::Timeout::After(WORKER_IDLE);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let runtime = crate::runtime::current().enable_all().build()?;
        let serve = async move {
            let stopped = async { drop(rx.await) };
            match door {
                Door::Tcp(listener) => {
                    listener.set_nonblocking(true)?;
                    let listener = tokio::net::TcpListener::from_std(listener)?;
                    server.tcp(listener, stopped).await
                }
                Door::Unix(listener) => {
                    listener.set_nonblocking(true)?;
                    let listener = tokio::net::UnixListener::from_std(listener)?;
                    server.unix(listener, stopped).await
                }
            }
        };
        let thread = thread().spawn(move || runtime.block_on(serve).map(drop))?;
        Ok((Box::new(|| drop(tx)), thread))
    }

    fn callback(plan: Plan, shared: &Arc<Shared>, door: Door) -> io::Result<Started> {
        let Door::Tcp(listener) = door else {
            return Err(io::Error::other("the callback server has TCP alone"));
        };
        let watched = plan.state == State::Watched;
        let mut config = callback::Config {
            // Whoever watches for clients that leave has one exchange with each.
            exchange: if watched {
                ExchangeConfig::default()
            } else {
                ExchangeConfig::streaming()
            },
            admission: plan.admission(),
            ..callback::Config::default()
        };
        config.exchange.head_timeouts = patient();
        config.transport.write_timeout = straumr_base::time::Timeout::After(DAY);
        let server = callback::Server::from_listener(listener, config)?;
        let handle = server.shutdown_handle();
        let shared = Arc::clone(shared);
        let ordinary: Arc<[u8]> = (0..ORDINARY).map(pattern).collect();
        let serve = move || {
            server.serve_with_context(
                if watched {
                    straumr_server::blocking::Monitoring::Disconnect(Default::default())
                } else {
                    straumr_server::blocking::Monitoring::Off
                },
                move |head, ctx| {
                    shared.request(ctx.id());
                    let waits = head.path() == "/wait";
                    let (shared, ordinary) = (Arc::clone(&shared), Arc::clone(&ordinary));
                    Decision::ReadBody(move |_: Result<_, _>, ctx: &callback::Context<'_>| {
                        if !waits {
                            return Ok(Response::new(FinalStatus::OK).body(ordinary.to_vec()));
                        }
                        let (reply, replied) = callback::reply_channel();
                        lock(&shared.replies).push(reply);
                        let mut inside = Inside::enter(&shared);
                        let waited = ctx.wait(&replied, ctx.now() + DAY)?;
                        inside.good = matches!(waited, Wait::Ready(()));
                        Ok(done())
                    })
                },
            )
        };
        let thread = thread().spawn(move || serve().map(drop))?;
        Ok((Box::new(move || handle.shutdown()), thread))
    }

    /// Have it stop, once.
    fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop();
        }
    }

    fn finish(mut self) -> Outcome {
        self.stop();
        self.thread
            .join()
            .map_err(|_| "the server panicked".to_owned())?
            .map_err(|e| format!("the server: {e}"))
    }
}
type Started = (Box<dyn FnOnce()>, JoinHandle<io::Result<()>>);
fn thread() -> std::thread::Builder {
    std::thread::Builder::new().name("idle-server".into())
}

// The observation.

/// The client process, which does one thing at a time and says when it is done.
struct Clients {
    child: Child,
    orders: Option<ChildStdin>,
    answers: crate::process::Lines,
}
impl Clients {
    fn start(mut command: std::process::Command, address: &str) -> Result<Self, Failure> {
        let mut child = command
            .args(["--address", address])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn_peer()
            .map_err(|e| format!("cannot start the clients: {e}"))?;
        let orders = child.stdin.take();
        let answers = child.lines(|_| true)?;
        Ok(Self {
            child,
            orders,
            answers,
        })
    }
    fn order(&mut self, order: &str) -> Outcome {
        let orders = self.orders.as_mut().ok_or("the clients are gone")?;
        writeln!(orders, "{order}").map_err(|e| format!("{order}: {e}"))?;
        let line = self.answers.next(order, step_limit())?;
        if line == order {
            Ok(())
        } else {
            Err(format!("the clients answered {order} with {line:?}"))
        }
    }
    fn alive(&mut self) -> Outcome {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(format!("the clients ended with {status}")),
            Err(e) => Err(format!("the clients: {e}")),
        }
    }
    fn finish(mut self) -> Outcome {
        drop(self.orders.take());
        self.child.finish()
    }
}

/// Wait until so many are in and so many are out.
fn until(
    shared: &Shared,
    clients: &mut Clients,
    server: &Running,
    what: &str,
    counts: (usize, usize),
) -> Outcome {
    let start = Instant::now();
    loop {
        // Asked first: the last one to be over can be what the server ends with.
        let ended = server.thread.is_finished();
        if shared.counts() == counts {
            return Ok(());
        }
        clients.alive()?;
        if ended {
            return Err(format!("the server ended before {what}"));
        }
        if start.elapsed() > step_limit() {
            let (entered, left) = shared.counts();
            return Err(format!("{what}: {entered} have begun and {left} are over"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A thread by its number and start time, since a number can be used again.
type Task = (u32, u64);

/// The voluntary context switches of each thread.
fn switches() -> Result<BTreeMap<Task, u64>, Failure> {
    let mut all = BTreeMap::new();
    let tasks = std::fs::read_dir("/proc/self/task").map_err(|e| e.to_string())?;
    for task in tasks {
        let task = task.map_err(|e| e.to_string())?;
        let read = |file| std::fs::read_to_string(task.path().join(file));
        let (Ok(status), Ok(stat)) = (read("status"), read("stat")) else {
            continue; // the thread ended while we looked
        };
        let count = status
            .lines()
            .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
            .and_then(|count| count.trim().parse().ok())
            .ok_or("a thread without a count of its context switches")?;
        // Field 22. The name before it may have spaces, and ends with the last `)`.
        let started = stat
            .rsplit(')')
            .next()
            .and_then(|rest| rest.split_whitespace().nth(19))
            .and_then(|ticks| ticks.parse().ok())
            .ok_or("a thread without a start time")?;
        let id = task.file_name().to_string_lossy().parse();
        let id = id.map_err(|e| format!("a thread's number: {e}"))?;
        let _new = all.insert((id, started), count);
    }
    Ok(all)
}

/// Everything that is read on both sides of the window.
struct Sample {
    at: Instant,
    counts: (usize, usize),
    progress: Vec<usize>,
    switches: BTreeMap<Task, u64>,
    resident: usize,
    live: Option<Live>,
    ticks: u64,
}
impl Sample {
    /// The memory first, before any of it is taken for this. The threads take time,
    /// so they are away from the window.
    fn before(shared: &Shared, baseline: Option<&alloc::Window>) -> Result<Self, Failure> {
        let (resident, live) = (resident_kib()?, live(baseline));
        let (at, switches) = (Instant::now(), switches()?);
        Ok(Self {
            at,
            switches,
            counts: shared.counts(),
            progress: shared.progress(),
            resident,
            live,
            ticks: cpu_ticks()?,
        })
    }
    fn after(shared: &Shared) -> Result<Self, Failure> {
        let (ticks, resident) = (cpu_ticks()?, resident_kib()?);
        let (counts, progress) = (shared.counts(), shared.progress());
        Ok(Self {
            switches: switches()?,
            at: Instant::now(),
            counts,
            progress,
            resident,
            live: None,
            ticks,
        })
    }
}

/// How much more of the heap the process has in use than at the baseline: how many bytes,
/// and in blocks of which sizes.
struct Live {
    bytes: i64,
    sizes: String,
}
/// In the build that counts that. The window of the observation begins a new count.
fn live(baseline: Option<&alloc::Window>) -> Option<Live> {
    let (totals, sizes) = baseline?.sample();
    Some(Live {
        bytes: totals.retained_bytes,
        sizes: sizes.live(),
    })
}

/// What is resident above the baseline, for each connection. It can be negative.
fn each(kib: usize, baseline: usize, connections: usize) -> Result<i64, Failure> {
    let signed = |n: usize| i64::try_from(n).map_err(|e| e.to_string());
    Ok((signed(kib)? - signed(baseline)?) * 1024 / signed(connections)?)
}

fn observe(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let command = crate::process::Role::ServerIdlePeer.with_plan(args)?;
    let plan = Plan::parse(args)?;
    let seconds = args.u64("seconds")?;
    args.finish()?;
    let observation = Duration::from_secs(seconds);
    let n = plan.connections;

    let mut phases = Phases::start(markers);
    let shared = Arc::new(Shared::default());
    let mut server = Running::start(plan, &shared).map_err(|e| format!("starting: {e}"))?;
    let mut clients = Clients::start(command, &server.address)?;
    std::thread::sleep(RETIRE);
    let fresh = switches()?.len();
    clients.order("warm")?;
    std::thread::sleep(RETIRE);
    // A thread that it has started for good is in the baseline.
    let start = Instant::now();
    while switches()?.len() > fresh && start.elapsed() < crate::process::Step::Drain.limit() {
        std::thread::sleep(Duration::from_millis(100));
    }
    let threads_baseline = switches()?.len();
    let baseline = resident_kib()?;
    let allocation = alloc::COUNTING.then(alloc::Window::open);

    clients.order("open")?;
    let inside = if plan.state == State::Idle { 0 } else { n };
    until(&shared, &mut clients, &server, "all wait", (inside, 0))?;
    let warm = if plan.state.rests() {
        let start = Instant::now();
        clients.order("round-1")?;
        let took = start.elapsed();
        std::thread::sleep(HELD);
        let warm = (resident_kib()?, live(allocation.as_ref()));
        Some((warm, switches()?.len(), took))
    } else {
        std::thread::sleep(HELD);
        None
    };
    std::thread::sleep(SETTLE);

    let before = Sample::before(&shared, allocation.as_ref())?;
    drop(allocation);
    phases.open_window();
    std::thread::sleep(observation);
    let window = phases.close_window();
    let after = Sample::after(&shared)?;
    // What the allocator had kept for itself is gone after that.
    let trimmed = alloc::trim().then(resident_kib).transpose()?;

    for (sample, end) in [(&before, "start"), (&after, "end")] {
        if sample.counts != (inside, 0) {
            let (entered, left) = sample.counts;
            return Err(format!(
                "{entered} had begun and {left} were over at the {end} of the window"
            ));
        }
        let stuck = |given: &usize| (1..STALLED).contains(given);
        if plan.state == State::Stalled
            && !(sample.progress.len() == n && sample.progress.iter().all(stuck))
        {
            return Err(format!("a reply was not stuck at the {end} of the window"));
        }
    }
    if before.progress != after.progress {
        return Err("a stalled reply went on".to_owned());
    }
    if window > observation + TOLERANCE {
        return Err(format!("the observation took {window:?}"));
    }

    match plan.state {
        State::Idle | State::Session => clients.order("round-2")?,
        State::Async => {
            let _before = shared.release.send_replace(true);
        }
        State::Sync | State::Watched if plan.server == Kind::Callback => {
            for reply in lock(&shared.replies).drain(..) {
                reply.send(()).map_err(|_| "a wait was given up")?;
            }
        }
        // The stop is what they wait for.
        State::Sync | State::Watched => server.stop(),
        State::Stalled => {}
    }
    if !plan.state.rests() {
        clients.order("finish")?;
    }
    // They say so once they have closed, and a session hears of that.
    clients.order("close")?;
    until(
        &shared,
        &mut clients,
        &server,
        "all are over",
        (inside, inside),
    )?;
    if shared.good.load(SeqCst) != inside {
        return Err("a wait did not end as it should".to_owned());
    }
    let ids = lock(&shared.ids).len();
    let requests = shared.requests.load(SeqCst);
    let expected = 1 + if plan.state == State::Idle { 3 * n } else { n };
    if (ids, requests) != (n + 1, expected) {
        return Err(format!("{requests} requests on {ids} connections"));
    }
    clients.finish()?;
    server.finish()?;
    phases.finish(report);

    report.describe(field::SERVER, name_of(KINDS, &plan.server));
    report.describe(field::STATE, name_of(STATES, &plan.state));
    report.describe(field::ASKED_PROTOCOL, plan.protocol());
    report.measure(field::ASKED_CONNECTIONS, n);
    report.measure(field::OBSERVATION_S, window.as_secs_f64());
    report.measure(
        field::KNOB_IDLE_BUFFER_BYTES,
        Config::default().idle_buffer_bytes,
    );
    report.measure(field::RESIDENT_BASELINE_KIB, baseline);
    let share = |bytes: i64| Ok::<_, Failure>(bytes / i64::try_from(n).map_err(|e| e.to_string())?);
    if let Some(live) = &before.live {
        report.measure(field::LIVE_BYTES_PER_CONNECTION, share(live.bytes)?);
        report.describe(field::LIVE_SIZES, &live.sizes);
    }
    if let Some(((warm, live), threads, took)) = warm {
        report.measure(field::THREADS_WARM, threads);
        if let Some(live) = live {
            report.measure(field::LIVE_WARM_BYTES_PER_CONNECTION, share(live.bytes)?);
            report.describe(field::LIVE_WARM_SIZES, live.sizes);
        }
        report.measure(field::ROUND_MS, millis(took));
        report.measure(field::RESIDENT_WARM_KIB, warm);
        report.measure(field::WARM_BYTES_PER_CONNECTION, each(warm, baseline, n)?);
    }
    report.measure(field::RESIDENT_START_KIB, before.resident);
    report.measure(field::RESIDENT_END_KIB, after.resident);
    report.measure(
        field::BYTES_PER_CONNECTION,
        each(before.resident, baseline, n)?,
    );
    report.measure(
        field::END_BYTES_PER_CONNECTION,
        each(after.resident, baseline, n)?,
    );
    if let Some(trimmed) = trimmed {
        report.measure(
            field::TRIMMED_BYTES_PER_CONNECTION,
            each(trimmed, baseline, n)?,
        );
    }
    report.measure(field::THREADS_BASELINE, threads_baseline);
    report.measure(field::THREADS_START, before.switches.len());
    report.measure(field::THREADS_END, after.switches.len());
    let gone = |of: &Sample, from: &Sample| {
        let missing = |thread: &&Task| !from.switches.contains_key(*thread);
        of.switches.keys().filter(missing).count()
    };
    report.measure(field::THREADS_SEEN_ONLY_AT_START, gone(&before, &after));
    report.measure(field::THREADS_SEEN_ONLY_AT_END, gone(&after, &before));
    report.measure(field::CPU_TICKS, after.ticks.saturating_sub(before.ticks));
    let switched: u64 = after
        .switches
        .iter()
        .filter_map(|(thread, count)| Some(count.saturating_sub(*before.switches.get(thread)?)))
        .sum();
    let scanned = after.at - before.at;
    report.measure(field::VOLUNTARY_SWITCHES, switched);
    report.measure(field::SWITCHES_OVER_MS, millis(scanned));
    report.measure(
        field::VOLUNTARY_SWITCHES_PER_CONNECTION_S,
        switched as f64 / n as f64 / scanned.as_secs_f64(),
    );
    Ok(())
}
