//! The server's side of a run: the server, the generator as a child, and the
//! window between them.

use super::stats::{self, Lines};
use super::{Common, Driver, Shape, app, pin};
use crate::common::{Failure, Markers, Outcome, Phases, Report, millis, read_fixture};
use crate::process::{Process as Child, SpawnPeer as _};
use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::process::{ChildStdin, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::Duration;
use straumr_bench::figure::field;
use straumr_server::tls::{Acceptor, Identity};
use straumr_server::web::{App, Config, Http2, blocking, runtime};
use straumr_server::{Admission, DrainReport, ListenerEvent};

/// A server on a thread of its own, and how to end it.
struct Serving {
    address: SocketAddr,
    /// Threads the runtime runs tasks on. None for the blocking server.
    workers: Option<usize>,
    stop: Box<dyn FnOnce()>,
    /// Gives the connections that were left over.
    thread: JoinHandle<io::Result<usize>>,
    events: Receiver<ListenerEvent>,
}

impl Serving {
    fn start(common: &Common, app: App, admission: Admission) -> Result<Self, Failure> {
        let acceptor = common.tls.then(|| identity(common)).transpose()?;
        let mut config = Config::default();
        // Only an eviction ends a connection that is idle.
        config.exchange.head_timeouts.idle = Some(straumr_base::time::Timeout::Off);
        config.http2 = common
            .h2
            .then(|| Http2::default().with_prior_knowledge(!common.tls));
        let (tx, events) = mpsc::sync_channel(1024);
        let failed = |e: io::Error| format!("starting the server: {e}");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(failed)?;
        let address = listener.local_addr().map_err(failed)?;
        let name = std::thread::Builder::new().name("server".into());
        let (stop, workers, thread): (Box<dyn FnOnce()>, _, _) =
            if common.driver == Driver::Blocking {
                let mut server = blocking::Server::new(app).with_events(tx);
                (server.config, server.admission) = (config, admission);
                let server = match acceptor {
                    Some(acceptor) => server.tls(listener, acceptor),
                    None => server.tcp(listener),
                };
                let handle = server.shutdown_handle();
                let thread = name
                    .spawn(move || server.serve().map(DrainReport::survivors))
                    .map_err(failed)?;
                (Box::new(move || handle.shutdown()), None, thread)
            } else {
                listener.set_nonblocking(true).map_err(failed)?;
                // The second takes as many threads as there are CPUs for the server.
                let mut runtime = common
                    .driver
                    .builder(common.cpus.server.len())
                    .ok_or("missing async runtime")?;
                let runtime = runtime.enable_all().build().map_err(failed)?;
                let workers = runtime.metrics().num_workers();
                let mut server = runtime::Server::new(app).with_events(tx);
                (server.config, server.admission) = (config, admission);
                let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
                let serve = async move {
                    let listener = tokio::net::TcpListener::from_std(listener)?;
                    let stopped = async { drop(stopped.await) };
                    match acceptor {
                        Some(acceptor) => server.tls(listener, acceptor, stopped).await?,
                        None => server.tcp(listener, stopped).await?,
                    };
                    Ok(0)
                };
                // The accept loop is on this thread, as that of a `tokio::main` is.
                let thread = name.spawn(move || runtime.block_on(serve));
                (
                    Box::new(|| drop(stop)),
                    Some(workers),
                    thread.map_err(failed)?,
                )
            };
        Ok(Self {
            address,
            workers,
            stop,
            thread,
            events,
        })
    }

    /// Stop, and see that the server had nothing to tell of but its own coming and going
    /// and what `may` be. The number of the latter, as far as the channel had room.
    fn finish(self, may: fn(&ListenerEvent) -> bool) -> Result<usize, Failure> {
        (self.stop)();
        let left = self
            .thread
            .join()
            .map_err(|_| "the server panicked".to_owned())?
            .map_err(|e| format!("the server: {e}"))?;
        if left > 0 {
            return Err(format!("the server gave up on {left} connections"));
        }
        let events: Vec<_> = self
            .events
            .try_iter()
            .filter(|event| {
                !matches!(
                    event,
                    ListenerEvent::Listening { .. }
                        | ListenerEvent::Stopping {
                            kind: straumr_server::StopKind::Graceful
                        }
                ) && !matches!(event, ListenerEvent::Drained { report } if report.survivors() == 0)
            })
            .collect();
        if let Some(event) = events.iter().find(|event| !may(event)) {
            return Err(format!(
                "the server told of {} events, such as {event:?}",
                events.len()
            ));
        }
        Ok(events.len())
    }
}

fn identity(common: &Common) -> Result<Acceptor, Failure> {
    let (leaf, key) = (read_fixture(&common.leaf)?, read_fixture(&common.key)?);
    Identity::from_der(vec![leaf], &key)
        .map_err(io::Error::from)
        .and_then(|identity| Acceptor::new(identity).map_err(io::Error::from))
        .map_err(|e| format!("the server's identity: {e}"))
}

/// The generator's process.
struct Generator {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: crate::process::Lines,
}

impl Generator {
    fn start(args: &[(&str, String)], root: Option<&std::path::Path>) -> Result<Self, Failure> {
        let mut command = crate::process::Role::ServerClient.command()?;
        if let Some(root) = root {
            command.arg("--root").arg(root);
        }
        let mut child = command
            .args(
                args.iter()
                    .flat_map(|(name, value)| [format!("--{name}"), value.clone()]),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn_peer()
            .map_err(|e| format!("cannot start the generator: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.lines(|_| true)?;
        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }
    fn line(&mut self) -> Result<String, Failure> {
        self.stdout
            .next("load generator", crate::process::Step::Start.limit())
    }
    fn hear(&mut self, word: &str) -> Outcome {
        // Only the generator sees progress during the silent work interval.
        let line = if word == "done" {
            self.stdout.unbounded_next("load generator")?
        } else {
            self.line()?
        };
        if line == word {
            Ok(())
        } else {
            Err(format!("the generator said {line:?}, not {word}"))
        }
    }
    fn say(&mut self, word: &str) -> Outcome {
        let stdin = self.stdin.as_mut().ok_or("the generator has no stdin")?;
        writeln!(stdin, "{word}").map_err(|e| format!("telling the generator: {e}"))
    }
    fn lines(&mut self) -> Result<Lines, Failure> {
        let mut lines = Lines::new();
        loop {
            let line = self.line()?;
            if line == "end" {
                return Ok(lines);
            }
            let (key, value) = line.split_once('=').ok_or("the generator said no figure")?;
            if lines.len() >= 1024 {
                return Err("too many load figures".to_owned());
            }
            lines.push((key.to_owned(), value.to_owned()));
        }
    }
    fn finish(mut self) -> Outcome {
        drop(self.stdin.take());
        self.child.finish()
    }
}

/// What a bench has to say of its run.
pub struct Plan<'a> {
    pub common: &'a Common,
    pub app: App,
    pub admission: Admission,
    pub shape: Shape,
    pub work: &'static str,
    /// The work's own arguments.
    pub args: Vec<(&'static str, String)>,
    /// Called as the window opens, for counters that go on from the warm-up.
    pub opens: Box<dyn FnMut() + 'a>,
    /// Called in the middle of the window, if the generator asks for that.
    pub held: Option<Box<dyn FnMut() -> Outcome + 'a>>,
    /// Called once the window is closed, before the generator does anything else.
    pub closes: Box<dyn FnMut() + 'a>,
    /// The generator has something left to ask for after that.
    pub probes: bool,
    /// Which events the server may tell of, beside that it listens and that it stops.
    pub may_tell: fn(&ListenerEvent) -> bool,
}

/// What a run came to.
pub struct Ran {
    pub window: Duration,
    /// Memory of the server as the window opened, in KiB.
    pub resident: u64,
    /// The generator's figures.
    lines: Lines,
}

impl Ran {
    pub fn count(&self, key: &str) -> Result<u64, Failure> {
        let line = self.lines.iter().find(|(name, _)| name == key);
        let (_, value) = line.ok_or_else(|| format!("the generator gave no {key}"))?;
        value.parse().map_err(|e| format!("{key} {value:?}: {e}"))
    }
}

/// One run: the server on its CPUs, the generator on its own, the window, and what
/// is the same in every report.
pub fn run(plan: Plan<'_>, report: &mut Report, markers: &Markers) -> Result<Ran, Failure> {
    let mut phases = Phases::start(markers);
    let common = plan.common;
    let cpus = &common.cpus;
    let server = Serving::start(common, plan.app, plan.admission)?;
    let mut args = vec![
        ("cpus", pin::list(&cpus.generator)),
        ("port", server.address.port().to_string()),
        ("protocol", if common.h2 { "h2" } else { "h1" }.to_owned()),
        ("work", plan.work.to_owned()),
    ];
    args.push((
        "shape",
        serde_json::to_string(&plan.shape).map_err(|e| e.to_string())?,
    ));
    args.extend(plan.args);
    let mut generator = Generator::start(&args, common.tls.then_some(&common.root))?;
    generator.hear("ready")?;

    let (mut opens, mut closes) = (plan.opens, plan.closes);
    opens();
    let resident = stats::resident_kib()?;
    stats::reset_peak()?;
    let cpu = stats::cpu_seconds()?;
    phases.open_window();
    generator.say("go")?;
    if let Some(mut held) = plan.held {
        generator.hear("held")?;
        held()?;
        generator.say("release")?;
    }
    generator.hear("done")?;
    let window = phases.close_window();
    let peak = stats::peak_kib()?;
    let cpu = stats::cpu_seconds()? - cpu;
    closes();
    if plan.probes {
        generator.say("probe")?;
    }
    let lines = generator.lines()?;
    generator.finish()?;
    let workers = server.workers.unwrap_or(0);
    let events = server.finish(plan.may_tell)?;
    phases.finish(report);
    common.put(report);
    report.describe(field::SERVER_CPUS, pin::list(&cpus.server));
    report.describe(field::CLIENT_CPUS, pin::list(&cpus.generator));
    report.describe(field::EXCLUDED_PARTIAL_CPUS, pin::list(&cpus.partial));
    report.measure(field::RUNTIME_WORKERS, workers);
    let answered: u64 = lines
        .iter()
        .find(|(key, _)| key == "answered")
        .and_then(|(_, value)| value.parse().ok())
        .ok_or("the generator answered for nothing")?;
    report.measure(field::SERVER_CPU_MS, millis(Duration::from_secs_f64(cpu)));
    let each = cpu * 1e6 / answered.max(1) as f64;
    report.measure(field::SERVER_CPU_US_PER_REQUEST, each);
    report.measure(
        field::REQUESTS_PER_S,
        answered as f64 / window.as_secs_f64(),
    );
    report.measure(field::RSS_OPEN_KIB, resident);
    report.measure(field::RSS_PEAK_KIB, peak);
    report.measure(field::SERVER_EVENTS, events);
    stats::put_all(report, lines.clone())?;
    Ok(Ran {
        window,
        resident,
        lines,
    })
}

/// Places for so many connections, and a queue for as many as may come at once.
pub fn admission(places: u64, clients: u64) -> Result<Admission, Failure> {
    Ok(Admission {
        max_connections: super::size(places)?,
        max_pending: super::size(clients)?,
        // Whoever waits stays, and only idle connections make room.
        admission_timeout: straumr_base::time::Timeout::Off,
        head_grace: straumr_base::time::Timeout::Off,
        ..Admission::default()
    })
}

/// How late the wakes of a helper were.
pub fn put_late(report: &mut Report, helper: &app::Helper) {
    let late = helper.late();
    report.measure(field::WAITS, late.len());
    report.measure(field::WAKE_LATE_MEAN_US, late.mean_us());
    report.measure(field::WAKE_LATE_P99_US, late.quantile_us(990));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// No gate runs a bench, and an event that is new to the server fails them all.
    #[test]
    fn a_server_that_only_comes_and_goes_tells_of_nothing() {
        for driver in [Driver::Blocking, Driver::TokioCurrent, Driver::TokioMulti] {
            let none = PathBuf::new;
            let common = Common {
                cpus: pin::Split {
                    server: Vec::new(),
                    generator: Vec::new(),
                    partial: Vec::new(),
                },
                driver,
                cores: 1,
                h2: false,
                tls: false,
                root: none(),
                leaf: none(),
                key: none(),
            };
            let server = Serving::start(&common, App::default(), admission(4, 4).unwrap()).unwrap();
            drop(std::net::TcpStream::connect(server.address).unwrap());
            assert_eq!(server.finish(|_| false), Ok(0));
        }
    }
}
