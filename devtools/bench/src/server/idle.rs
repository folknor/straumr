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
straumr_bench::control_words!(Order{Warm="warm",Open="open",First="round-1",Last="round-2",Finish="finish",Close="close"});
use straumr_bench::wire::Version;

use peer::peer;
use straumr_bench::figure::field;

use crate::common::{Args, Failure, Outcome, Report, millis};
use crate::process::{Process as Child, SpawnPeer as _};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{ChildStdin, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use straumr_bench::alloc;
use straumr_bench::procfs::{cpu_ticks, resident_kib};
use straumr_server::{Admission, blocking::ReplySender};
mod running;
use running::Running;
use straumr_server::web::Config;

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
    version: Version,
    connections: usize,
}
impl Plan {
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        Ok(Self {
            server: named(args, "server", KINDS)?,
            state: named(args, "state", STATES)?,
            version: Version::parse(args)?,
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
        self.version.name()
    }
}

#[path = "../generated/server_idle.rs"]
pub(crate) mod commands;

/// Byte `at` of every long body. The period is no power of two, so a block that is
/// lost or sent twice shows.
fn pattern(at: usize) -> u8 {
    u8::try_from(at % 251).unwrap_or_default()
}

// The server's side.

#[derive(Clone, Copy, PartialEq, Eq)]
struct Counts {
    entered: usize,
    left: usize,
}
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
    fn counts(&self) -> Counts {
        Counts {
            entered: self.entered.load(SeqCst),
            left: self.left.load(SeqCst),
        }
    }
    fn progress(&self) -> Vec<usize> {
        let given = lock(&self.given);
        given.iter().map(|given| given.load(SeqCst)).collect()
    }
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
            .map_err(|e| {
                crate::common::Class::Peer.error(format!("cannot start the clients: {e}"))
            })?;
        let orders = child.stdin.take();
        let answers = child.lines(|_| true)?;
        Ok(Self {
            child,
            orders,
            answers,
        })
    }
    fn order(&mut self, signal: Order) -> Outcome {
        let order = signal.text();
        let orders = self.orders.as_mut().ok_or("the clients are gone")?;
        writeln!(orders, "{order}").map_err(|e| format!("{order}: {e}"))?;
        let line = self.answers.next(order, step_limit())?;
        if Order::parse(&line)? == signal {
            Ok(())
        } else {
            Err(crate::common::Class::Peer
                .error(format!("the clients answered {order} with {line:?}")))
        }
    }
    fn alive(&mut self) -> Outcome {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => {
                Err(crate::common::Class::Peer.error(format!("the clients ended with {status}")))
            }
            Err(e) => Err(crate::common::Class::Peer.error(format!("the clients: {e}"))),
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
    counts: Counts,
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
            return Err(format!("the server ended before {what}").into());
        }
        if start.elapsed() > step_limit() {
            let Counts { entered, left } = shared.counts();
            return Err(format!("{what}: {entered} have begun and {left} are over").into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

use straumr_bench::procfs::{Task, switches};
/// Everything that is read on both sides of the window.
struct Sample {
    at: Instant,
    counts: Counts,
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

fn observe(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let command = crate::process::Role::ServerIdlePeer.with_plan(args)?;
    let plan = Plan::parse(args)?;
    let seconds = args.u64("seconds")?;
    args.finish()?;
    let observation = Duration::from_secs(seconds);
    let n = plan.connections;

    let shared = Arc::new(Shared::default());
    let mut server = Running::start(plan, &shared).map_err(|e| format!("starting: {e}"))?;
    let mut clients = Clients::start(command, &server.address)?;
    std::thread::sleep(RETIRE);
    let fresh = switches()?.len();
    clients.order(Order::Warm)?;
    std::thread::sleep(RETIRE);
    // A thread that it has started for good is in the baseline.
    let start = Instant::now();
    while switches()?.len() > fresh && start.elapsed() < crate::process::Step::Drain.limit() {
        std::thread::sleep(Duration::from_millis(100));
    }
    let threads_baseline = switches()?.len();
    let baseline = resident_kib()?;
    let allocation = alloc::COUNTING.then(alloc::Window::open);

    clients.order(Order::Open)?;
    let inside = if plan.state == State::Idle { 0 } else { n };
    until(
        &shared,
        &mut clients,
        &server,
        "all wait",
        Counts {
            entered: inside,
            left: 0,
        },
    )?;
    let warm = if plan.state.rests() {
        let start = Instant::now();
        clients.order(Order::First)?;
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
    let measuring = setup.open();
    std::thread::sleep(observation);
    let measured = measuring.close();
    let window = measured.duration();
    let after = Sample::after(&shared)?;
    // What the allocator had kept for itself is gone after that.
    let trimmed = alloc::trim().then(resident_kib).transpose()?;

    for (sample, end) in [(&before, "start"), (&after, "end")] {
        if sample.counts
            != (Counts {
                entered: inside,
                left: 0,
            })
        {
            let Counts { entered, left } = sample.counts;
            return Err(format!(
                "{entered} had begun and {left} were over at the {end} of the window"
            )
            .into());
        }
        let stuck = |given: &usize| (1..STALLED).contains(given);
        if plan.state == State::Stalled
            && !(sample.progress.len() == n && sample.progress.iter().all(stuck))
        {
            return Err(crate::common::Class::Void
                .error(format!("a reply was not stuck at the {end} of the window")));
        }
    }
    if before.progress != after.progress {
        return Err("a stalled reply went on".to_owned().into());
    }
    report.measure(field::KNOB_TOLERANCE, millis(TOLERANCE));
    if window > observation + TOLERANCE {
        return Err(crate::common::Class::Void.error(format!("the observation took {window:?}")));
    }

    match plan.state {
        State::Idle | State::Session => clients.order(Order::Last)?,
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
        clients.order(Order::Finish)?;
    }
    // They say so once they have closed, and a session hears of that.
    clients.order(Order::Close)?;
    until(
        &shared,
        &mut clients,
        &server,
        "all are over",
        Counts {
            entered: inside,
            left: inside,
        },
    )?;
    if shared.good.load(SeqCst) != inside {
        return Err("a wait did not end as it should".to_owned().into());
    }
    let ids = lock(&shared.ids).len();
    let requests = shared.requests.load(SeqCst);
    let expected = 1 + if plan.state == State::Idle { 3 * n } else { n };
    if (ids, requests) != (n + 1, expected) {
        return Err(format!("{requests} requests on {ids} connections").into());
    }
    clients.finish()?;
    server.finish()?;
    let finished = measured.finish(report);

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
    Ok(finished)
}
