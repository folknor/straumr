//! `server-client --work standing|connect|bodies ...`: the load generator.

use crate::tls_fixture::{FixturePolicy, LOAD};
use straumr_bench::wire::Transport;

use straumr_bench::wire::Version;

use super::stats::{self, Histogram, Lines, put_times, us};
use super::wire::{Conn, Got, MOVED, Prepared, Progress, Target};
use super::{Shape, pin, size};
use crate::common::{Args, Failure, Outcome, millis};
use std::collections::HashMap;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use straumr_pki::RootCertStore;
use straumr_tls::tls::{ClientConfig, Trust};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

pub fn run(args: &mut Args) -> Outcome {
    let cpus = pin::parse(&args.string("cpus")?)?;
    let target = target(args)?;
    let shape = Shape::parse(args)?;
    let work = args.string("work")?;
    let what = Arc::new(Prepared::new(
        shape,
        if target.tls.is_some() {
            Transport::Tls
        } else {
            Transport::Clear
        },
    ));
    match work.as_str() {
        "standing" => standing(args, &cpus, &target, &what),
        "connect" => connect(args, &cpus, &target, &what),
        "bodies" => bodies(args, &cpus, &target, &what),
        _ => Err(crate::common::Class::Defect.error("unhandled choice")),
    }
}

fn start(cpus: &[usize], target: &Target) -> Result<Runtime, Failure> {
    pin::to(cpus)?;
    let runtime = crate::runtime::multi(cpus.len())
        .enable_all()
        .build()
        .map_err(|e| format!("the generator's runtime: {e}"))?;
    let port = target.address.port();
    std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(move || watch_dog(port))
        .map_err(|e| format!("starting the watchdog: {e}"))?;
    Ok(runtime)
}

fn target(args: &mut Args) -> Result<Target, Failure> {
    let port = u16::try_from(args.u64("port")?).map_err(|e| e.to_string())?;
    let version = Version::parse(args)?;
    let tls = match args.raw("root") {
        None => None,
        Some(root) => {
            let mut roots = RootCertStore::new();
            roots
                .add_der(straumr_bench::fixture::Fixture::Object.read(root.as_ref())?)
                .map_err(|e| format!("root certificate: {e:?}"))?;
            let config = ClientConfig::builder(
                LOAD.client_policy().tls13_only(),
                Trust::roots(roots).map_err(|e| format!("roots: {e:?}"))?,
            )
            .server_name("localhost")
            .alpn(vec![version.protocol().alpn().to_vec()])
            .build()
            .map_err(|e| format!("client config: {e:?}"))?;
            Some(config)
        }
    };
    Ok(Target {
        address: (Ipv4Addr::LOCALHOST, port).into(),
        version,
        tls,
    })
}

/// Ends the process if nothing moves, which nobody else would notice before the
/// deadline of the bench.
fn watch_dog(port: u16) {
    let mut seen = (0, Instant::now());
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let moved = MOVED.get();
        if moved != seen.0 {
            seen = (moved, Instant::now());
        } else if seen.1.elapsed() > crate::process::Step::Progress.limit() {
            sockets(port);
            crate::common::Class::Peer
                .error(format!(
                    "no reply for {} s",
                    crate::process::Step::Progress.limit().as_secs()
                ))
                .terminate(true);
        }
    }
}

/// Say what the system has of the connections, both ends of them: who owes whom, for
/// a run that is stuck.
#[expect(clippy::print_stderr, reason = "diagnose a stalled load run")]
fn sockets(port: u16) {
    let table = match std::fs::read_to_string("/proc/net/tcp") {
        Ok(table) => table,
        Err(error) => {
            eprintln!("note: cannot inspect /proc/net/tcp: {error}");
            return;
        }
    };
    let port = format!(":{port:04X}");
    let mut kinds: std::collections::BTreeMap<String, (u64, String)> = Default::default();
    for line in table.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [_, local, remote, state, queues, ..] = fields.as_slice() else {
            continue;
        };
        let end = match (local.ends_with(&port), remote.ends_with(&port)) {
            (true, _) => "server",
            (_, true) => "client",
            _ => continue,
        };
        // TIME_WAIT is nobody's.
        if *state != "06" {
            let kind = format!("{end} state={state} unsent:unread={queues}");
            let (count, example) = kinds.entry(kind).or_default();
            *count += 1;
            *example = format!("{local} {remote}");
        }
    }
    for (kind, (count, example)) in kinds {
        eprintln!("note: {count} sockets of the {kind}, such as {example}");
    }
}

/// Tell the server's process.
fn say(signal: super::Signal) -> Outcome {
    write_line(signal.text())
}
fn write_line(word: &str) -> Outcome {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{word}")
        .and_then(|()| out.flush())
        .map_err(|e| format!("telling the server's process: {e}").into())
}

fn hear(signal: super::Signal) -> Outcome {
    let word = signal.text();
    let line = crate::process::record(&mut std::io::stdin().lock())
        .map_err(|e| format!("hearing the server's process: {e}"))?
        .ok_or("server control pipe closed")?;
    if super::Signal::parse(&line)? == signal {
        Ok(())
    } else {
        Err(format!("the server's process said {line:?}, not {word}").into())
    }
}

fn tell(lines: Lines) -> Outcome {
    for (key, value) in lines {
        write_line(&format!("{key}={value}"))?;
    }
    say(super::Signal::End)
}

/// The generator's own CPU time, to see whether it was what held up the run.
struct Effort {
    cpu: f64,
    threads: HashMap<straumr_bench::procfs::Task, f64>,
    start: Instant,
}

impl Effort {
    fn start() -> Result<Self, Failure> {
        Ok(Self {
            cpu: stats::cpu_seconds()?,
            threads: stats::thread_seconds()?,
            start: Instant::now(),
        })
    }
    fn put(self, lines: &mut Lines) -> Outcome {
        let window = self.start.elapsed().as_secs_f64();
        let cpu = stats::cpu_seconds()? - self.cpu;
        let busiest = stats::thread_seconds()?
            .iter()
            .map(|(thread, now)| now - self.threads.get(thread).unwrap_or(&0.0))
            .fold(0.0, f64::max);
        lines.push(("client_cpu_ms".into(), us(cpu * 1e3)));
        let busiest = format!("{:.3}", busiest / window);
        lines.push(("client_busiest_thread".into(), busiest));
        Ok(())
    }
}

/// Wait for all of them, and fail with the first that does.
async fn all<T: 'static>(tasks: &mut JoinSet<Result<T, Failure>>) -> Result<Vec<T>, Failure> {
    let mut done = Vec::with_capacity(tasks.len());
    while let Some(task) = tasks.join_next().await {
        done.push(task.map_err(|e| format!("a task of the generator: {e}"))??);
    }
    Ok(done)
}

/// `n` connections that are ready for `depth` requests each, and have sent `warmup`.
async fn open(
    target: &Target,
    what: &Arc<Prepared>,
    n: u64,
    depth: usize,
    warmup: u64,
) -> Result<Vec<Conn>, Failure> {
    let mut tasks = JoinSet::new();
    let mut open = Vec::new();
    for _ in 0..n {
        // No more at once than the backlog of any listener has room for.
        if tasks.len() == 64
            && let Some(task) = tasks.join_next().await
        {
            open.push(task.map_err(|e| format!("a task of the generator: {e}"))??);
        }
        let (target, what) = (target.clone(), Arc::clone(what));
        tasks.spawn(async move {
            let mut conn = Conn::new(target.dial(None).await?.io, target.version);
            conn.ready(depth).await?;
            conn.run(&what, warmup, depth.min(size(warmup)?), &mut Got::default())
                .await?;
            Ok(conn)
        });
    }
    open.extend(all(&mut tasks).await?);
    Ok(open)
}

async fn close(conns: Vec<Conn>) -> Outcome {
    let mut tasks = JoinSet::new();
    for mut conn in conns {
        tasks.spawn(async move { conn.close().await });
    }
    all(&mut tasks).await.map(drop)
}

/// The same number of requests on each of the connections.
fn standing(args: &mut Args, cpus: &[usize], target: &Target, what: &Arc<Prepared>) -> Outcome {
    let connections = args.u64("connections")?;
    let depth = size(args.u64("depth")?)?;
    let quota = args.u64("quota")?;
    let warmup = args.u64("warmup")?;
    args.finish()?;
    let runtime = start(cpus, target)?;
    let conns = runtime.block_on(open(target, what, connections, depth, warmup))?;
    say(super::Signal::Ready)?;
    hear(super::Signal::Go)?;
    let effort = Effort::start()?;
    let start = effort.start;
    let done = runtime.block_on(async {
        let mut tasks = JoinSet::new();
        for mut conn in conns {
            let what = Arc::clone(what);
            tasks.spawn(async move {
                let mut got = Got::default();
                conn.run(&what, quota, depth, &mut got).await?;
                Ok((conn, got))
            });
        }
        all(&mut tasks).await
    })?;
    say(super::Signal::Done)?;
    let mut lines = Lines::new();
    effort.put(&mut lines)?;
    let mut times = Histogram::default();
    let mut first = Duration::MAX;
    let mut conns = Vec::new();
    for (conn, got) in done {
        times.merge(&got.times);
        first = first.min(got.done.map_or(Duration::ZERO, |done| done - start));
        conns.push(conn);
    }
    lines.push(("answered".into(), times.len().to_string()));
    lines.push(("first_done_ms".into(), millis(first).to_string()));
    lines.push(("mean_us".into(), us(times.mean_us())));
    put_times(&mut lines, "latency", &times)?;
    tell(lines)?;
    runtime.block_on(close(conns))
}

/// A source for the `n`th connection: an address of the loopback net that no other
/// has, so that those that linger in TIME_WAIT take the ports of none.
fn source(n: u64) -> Ipv4Addr {
    let [.., a, b, c] = n.to_be_bytes();
    Ipv4Addr::new(127, 1 + a, b, c)
}

/// What becomes of a connection after its reply.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ends {
    /// The client says goodbye, and waits for the server's.
    Client,
    /// It says goodbye and is gone.
    Leaver,
    /// The client waits for the server to.
    Server,
    /// Nobody does, until the server needs the place.
    Evicted,
}

/// What a client of `connect` has seen.
#[derive(Default)]
struct Visits {
    all: Histogram,
    connect: Histogram,
    handshake: Histogram,
    request: Histogram,
}

struct Visitor {
    target: Target,
    what: Arc<Prepared>,
    ends: Ends,
    /// Connections there have been, to give each its own source.
    dialed: Arc<AtomicU64>,
    /// Where those are kept that wait for their end.
    held: mpsc::UnboundedSender<Conn>,
}

impl Visitor {
    async fn visit(&self, seen: &mut Visits) -> Outcome {
        let start = Instant::now();
        let from = source(self.dialed.fetch_add(1, Relaxed));
        let dialed = self.target.dial(Some(from)).await?;
        let mut conn = Conn::new(dialed.io, self.target.version);
        conn.run(&self.what, 1, 1, &mut Got::default()).await?;
        let took = start.elapsed();
        seen.all.record(took);
        seen.connect.record(dialed.connect);
        seen.handshake.record(dialed.handshake);
        seen.request
            .record(took.saturating_sub(dialed.connect + dialed.handshake));
        match self.ends {
            Ends::Client => conn.close().await?,
            Ends::Leaver => conn.leave().await,
            Ends::Server => conn.ended().await?,
            Ends::Evicted => drop(self.held.send(conn)),
        }
        Ok(())
    }
    /// Until `left` is used up, which all clients share.
    async fn visits(&self, left: &AtomicU64) -> Result<Visits, Failure> {
        let mut seen = Visits::default();
        while left
            .try_update(Relaxed, Relaxed, |left| left.checked_sub(1))
            .is_ok()
        {
            self.visit(&mut seen).await?;
        }
        Ok(seen)
    }
}

/// `clients` at once make `connections` connections, one after another.
async fn visit(visitor: &Arc<Visitor>, clients: u64, connections: u64) -> Result<Visits, Failure> {
    let left = Arc::new(AtomicU64::new(connections));
    let mut tasks = JoinSet::new();
    for _ in 0..clients {
        let (visitor, left) = (Arc::clone(visitor), Arc::clone(&left));
        tasks.spawn(async move { visitor.visits(&left).await });
    }
    let mut seen = Visits::default();
    for part in all(&mut tasks).await? {
        seen.all.merge(&part.all);
        seen.connect.merge(&part.connect);
        seen.handshake.merge(&part.handshake);
        seen.request.merge(&part.request);
    }
    Ok(seen)
}

/// Those that wait for the server to end them. Each is watched by one task from its
/// reply on, which says when the end has come. Told to `probe`, the ones that are
/// left send another request, and say that.
struct Watchers {
    ended: mpsc::UnboundedReceiver<Outcome>,
    probed: mpsc::UnboundedReceiver<Conn>,
    probe: watch::Sender<bool>,
    /// How many have ended.
    seen: u64,
}

impl Watchers {
    fn start(what: &Arc<Prepared>, mut held: mpsc::UnboundedReceiver<Conn>) -> Self {
        let (closed, ended) = mpsc::unbounded_channel();
        let (answered, probed) = mpsc::unbounded_channel();
        let (probe, asked) = watch::channel(false);
        let what = Arc::clone(what);
        tokio::spawn(async move {
            while let Some(mut conn) = held.recv().await {
                let (closed, answered) = (closed.clone(), answered.clone());
                let (what, mut asked) = (Arc::clone(&what), asked.clone());
                tokio::spawn(async move {
                    tokio::select! {
                        end = conn.ended() => drop(closed.send(end)),
                        () = async { drop(asked.wait_for(|asked| *asked).await) } => {
                            let again = conn.run(&what, 1, 1, &mut Got::default()).await;
                            // It may have been told to go before that, and end only now.
                            // If anything else has ended it, the server counts fewer.
                            match again {
                                Ok(()) => drop(answered.send(conn)),
                                Err(_) => drop(closed.send(Ok(()))),
                            }
                        }
                    }
                });
            }
        });
        Self {
            ended,
            probed,
            probe,
            seen: 0,
        }
    }
    /// Have those that are left answer once more, and close them. With the ones that
    /// were closed they have to come to `all`.
    async fn survivors(&mut self, all: u64) -> Result<u64, Failure> {
        self.probe.send_replace(true);
        let mut left = Vec::new();
        while self.seen + (left.len() as u64) < all {
            let next = async {
                tokio::select! {
                    Some(end) = self.ended.recv() => end.map(|()| None),
                    Some(conn) = self.probed.recv() => Ok(Some(conn)),
                    else => Err("nobody watches".to_owned().into()),
                }
            };
            let next = tokio::time::timeout(crate::process::Step::Progress.limit(), next).await;
            match next.map_err(|_| "a connection is neither open nor closed".to_owned())?? {
                Some(conn) => left.push(conn),
                None => self.seen += 1,
            }
        }
        let survivors = left.len() as u64;
        close(left).await?;
        Ok(survivors)
    }
    /// Wait for `n` more to be closed.
    async fn ended(&mut self, n: u64) -> Outcome {
        for seen in 0..n {
            tokio::time::timeout(crate::process::Step::Progress.limit(), self.ended.recv())
                .await
                .map_err(|_| format!("the server closed {seen} connections, not {n}"))?
                .ok_or("nobody watches")??;
            self.seen += 1;
        }
        Ok(())
    }
}

fn connect(args: &mut Args, cpus: &[usize], target: &Target, what: &Arc<Prepared>) -> Outcome {
    let clients = args.u64("clients")?;
    let connections = args.u64("connections")?;
    let warmup = args.u64("warmup")?;
    // Idle connections that are there when the window opens.
    let standing = args.u64("standing")?;
    let ends = match args.string("ends")?.as_str() {
        "client" => Ends::Client,
        "leaver" => Ends::Leaver,
        "server" => Ends::Server,
        "evicted" => Ends::Evicted,
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    };
    args.finish()?;
    let runtime = start(cpus, target)?;
    let (held, hold) = mpsc::unbounded_channel();
    let _inside = runtime.enter();
    let mut watchers = Watchers::start(what, hold);
    let visitor = Arc::new(Visitor {
        target: target.clone(),
        what: Arc::clone(what),
        ends,
        dialed: Arc::default(),
        held,
    });
    runtime.block_on(async {
        visit(&visitor, clients, warmup + standing).await?;
        // The places are full from here on.
        if ends == Ends::Evicted {
            watchers.ended(warmup).await?;
        }
        Ok::<_, Failure>(())
    })?;
    say(super::Signal::Ready)?;
    hear(super::Signal::Go)?;
    let effort = Effort::start()?;
    let seen = runtime.block_on(async {
        let seen = visit(&visitor, clients, connections).await?;
        if ends == Ends::Evicted {
            watchers.ended(connections).await?;
        }
        Ok::<_, Failure>(seen)
    })?;
    say(super::Signal::Done)?;
    let mut lines = Lines::new();
    effort.put(&mut lines)?;
    lines.push(("answered".into(), seen.all.len().to_string()));
    lines.push(("mean_us".into(), us(seen.all.mean_us())));
    put_times(&mut lines, "latency", &seen.all)?;
    for (name, part) in [
        ("connect", &seen.connect),
        ("handshake", &seen.handshake),
        ("request", &seen.request),
    ] {
        lines.push((format!("{name}_p50_us"), us(part.quantile_us(500)?)));
    }
    // Only now, or the server would count what this asks of it to the window.
    hear(super::Signal::Probe)?;
    let there_were = if ends == Ends::Evicted {
        warmup + standing + connections
    } else {
        0
    };
    let survivors = runtime.block_on(watchers.survivors(there_were))?;
    lines.push(("closed".into(), (there_were - survivors).to_string()));
    lines.push(("survivors".into(), survivors.to_string()));
    tell(lines)
}

/// One upload from every slot, held back before its last byte.
fn bodies(args: &mut Args, cpus: &[usize], target: &Target, what: &Arc<Prepared>) -> Outcome {
    let connections = args.u64("connections")?;
    let depth = size(args.u64("depth")?)?;
    let settle = Duration::from_millis(args.u64("settle-ms")?);
    args.finish()?;
    let runtime = start(cpus, target)?;
    let first = Arc::new(Prepared::new(
        Shape::get(0),
        if target.tls.is_some() {
            Transport::Tls
        } else {
            Transport::Clear
        },
    ));
    let conns = runtime.block_on(async {
        let mut conns = open(target, &first, connections, depth, 1).await?;
        for conn in &mut conns {
            conn.ready(depth).await?;
        }
        Ok::<_, Failure>(conns)
    })?;
    say(super::Signal::Ready)?;
    hear(super::Signal::Go)?;
    let effort = Effort::start()?;
    let progress = Arc::new(Progress::default());
    let (release, released) = watch::channel(false);
    let _inside = runtime.enter();
    let mut tasks = JoinSet::new();
    let start = Instant::now();
    for mut conn in conns {
        let (what, progress) = (Arc::clone(what), Arc::clone(&progress));
        let released = released.clone();
        tasks.spawn(async move {
            conn.hold(&what, depth, &progress, released).await?;
            Ok(conn)
        });
    }
    drop(released);
    // From the start and not from when all is sent, which may never be before some
    // of it is let go.
    std::thread::sleep(settle.saturating_sub(start.elapsed()));
    let (now, taken) = (snapshot(&progress), Instant::now());
    say(super::Signal::Held)?;
    hear(super::Signal::Release)?;
    let lag = taken.elapsed();
    release.send_replace(true);
    let let_go = Instant::now();
    let conns = runtime.block_on(all(&mut tasks))?;
    let drain = let_go.elapsed();
    say(super::Signal::Done)?;
    let mut lines = now;
    lines.push(("snapshot_to_release_ms".into(), millis(lag).to_string()));
    lines.push(("drain_ms".into(), millis(drain).to_string()));
    effort.put(&mut lines)?;
    for (key, count) in [
        ("answered", &progress.answered),
        ("refused_503", &progress.refused),
        ("late_408", &progress.late),
    ] {
        lines.push((key.into(), count.get().to_string()));
    }
    tell(lines)?;
    runtime.block_on(close(conns))
}

/// How far everybody is, before anybody is let go. The connections go on meanwhile,
/// so what comes later in an upload is read first, and is never ahead of the rest.
fn snapshot(progress: &Progress) -> Lines {
    let [connection, stream] = &progress.credit;
    let kib = |bytes: &AtomicU64| bytes.load(Relaxed) / 1024;
    let complete = progress.complete.get();
    [
        ("held_complete", complete),
        ("held_heads", progress.heads.get()),
        ("held_sent_kib", kib(&progress.sent)),
        ("held_connection_credit_kib", kib(connection)),
        ("held_stream_credit_kib", kib(stream)),
        ("held_answered", progress.answered.get()),
        ("held_refused_503", progress.refused.get()),
    ]
    .map(|(key, value)| (key.to_owned(), value.to_string()))
    .into()
}
