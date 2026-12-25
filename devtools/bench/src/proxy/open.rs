//! `proxy-open --setting resolver|dns|delay --connector http|direct|connect
//! --rounds N`: requests that each open a connection, by a client that has a
//! setting for what the opening waits on.
//!
//! * `resolver`: `Config::resolver` knows every name at once. Whoever asks the
//!   system instead waits [`DNS_DELAY`] for the name server.
//! * `dns`: `ClientLimits::dns` allows [`LANES`] lookups at a time, and a round is
//!   that many opens at once, each for a name of its own. The pool that the
//!   process shares has room for fewer.
//! * `delay`: `ClientLimits::attempt_delay` is [`ATTEMPT_DELAY`]. The endpoint is
//!   `localhost`, silent on 127.0.0.1 and live on `::1`, so every open waits that
//!   long before it tries the second address, or the default if the setting does
//!   not get there.
//!
//! The connectors: `http` is `straumr_http::Direct`, which takes all three, and
//! so shows what a connector that does can reach. `direct` is `HttpConnector`
//! with a direct route, and `connect` the same through a proxy.
//!
//! The endpoint that is looked up and dialled is the origin, but for `connect`
//! the proxy: the origin then is a number and only the proxy has a name.
//! Whether a resolver that was set for origins should be asked for the name of
//! a proxy is for the crates to decide. The arm says whom it asked.
//!
//! The name server's counts are of the window. `dns_most` is the most names that
//! had an open question at one time: more than the shared pool allows, or the
//! `dns` setting did not get there. For `http` that is checked.

use super::isolate;
use super::peer::{CLOSE, Peer, ZONE, dropped, is_silent};
use super::support::{client, config, exchange, through};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, millis};
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};
use straumr_http::socket::DnsPool;
use straumr_http::{BlockingClient, ClientLimits, Config, Direct, Resolve};
use straumr_proxy::{HttpConnector, ProxyConnector, Resolver, TlsPolicy};

/// Opens at once in a round of `dns`.
const LANES: u16 = 64;
/// More than the lookups that the process shares.
const SHARED: u64 = 16;
/// How long the name server takes for an answer.
const DNS_DELAY: Duration = Duration::from_millis(20);
const ATTEMPT_DELAY: Duration = Duration::from_millis(10);
/// Rounds of setup, which start the threads that lookups run on.
const WARMUP: u64 = 2;
const MAX_ROUNDS: u64 = 5000;

/// A resolver that has the answer.
struct Known(Arc<AtomicU64>);
impl straumr_http::Resolver for Known {
    fn resolve(&self, _: &str, port: u16) -> Resolve {
        self.0.fetch_add(1, Relaxed);
        Box::pin(async move { Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]) })
    }
}

/// One request that has to open a connection.
struct Job {
    client: BlockingClient,
    url: String,
}

struct Lab {
    setting: String,
    connector: String,
    /// Of the endpoint with the name.
    port: u16,
    /// Of the origin behind a proxy.
    origin: u16,
    limits: ClientLimits,
    asked: Arc<AtomicU64>,
}

impl Lab {
    /// The opens of one lane, one for each round. Only a proxy's name has to
    /// be in the connector, so all others share a client.
    fn lane(&self, lane: u16, rounds: u64) -> Result<Vec<Job>, Failure> {
        let mut jobs: Vec<Job> = Vec::new();
        for round in 0..rounds {
            // No name is asked for twice.
            let host = match &*self.setting {
                "delay" => "localhost".to_owned(),
                _ => format!("n{round}-{lane}.{ZONE}"),
            };
            let named = format!("http://{host}:{}", self.port);
            let job = if self.connector == "connect" {
                let resolver = Resolver::routes(vec![through(&named)?]);
                Job {
                    client: self.client(Some(resolver))?,
                    url: format!("http://127.0.0.1:{}{CLOSE}0", self.origin),
                }
            } else {
                let client = match jobs.first() {
                    Some(first) => first.client.clone(),
                    None => self.client((self.connector == "direct").then(Resolver::direct))?,
                };
                Job {
                    client,
                    url: format!("{named}{CLOSE}0"),
                }
            };
            jobs.push(job);
        }
        Ok(jobs)
    }

    fn client(&self, routes: Option<Resolver>) -> Result<BlockingClient, Failure> {
        let base = match routes {
            Some(routes) => config(HttpConnector::new(ProxyConnector::new(routes))),
            None => config(Direct(TlsPolicy::default())),
        };
        let resolver: Option<Arc<dyn straumr_http::Resolver>> = match &*self.setting {
            "resolver" => Some(Arc::new(Known(Arc::clone(&self.asked)))),
            _ => None,
        };
        client(Config {
            resolver,
            limits: self.limits.clone(),
            ..base
        })
    }
}

/// The shortest and the longest open.
type Range = (Duration, Duration);

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    isolate::enter(args, None)?;
    let setting = args.choice("setting", &["resolver", "dns", "delay"])?;
    let connector = args.choice("connector", &["http", "direct", "connect"])?;
    let rounds = args.u64("rounds")?;
    if !(1..=MAX_ROUNDS).contains(&rounds) {
        return Err(format!("--rounds {rounds}: 1 to {MAX_ROUNDS}"));
    }

    let mut phases = Phases::start(markers);
    let mut peer = Peer::start(DNS_DELAY)?;
    let ports = peer.ports;
    let lanes = if setting == "dns" { LANES } else { 1 };
    let mut limits = ClientLimits::default();
    match &*setting {
        "dns" => {
            let room = NonZeroUsize::new(usize::from(LANES)).ok_or("no lanes")?;
            limits.dns = DnsPool::new(room);
        }
        "delay" => {
            limits.attempt_delay = ATTEMPT_DELAY;
            is_silent(ports.pair)?;
        }
        _ => {}
    }
    let lab = Lab {
        port: match (&*setting, &*connector) {
            ("delay", _) => ports.pair,
            (_, "connect") => ports.proxy,
            _ => ports.origin,
        },
        origin: ports.origin,
        limits,
        asked: Arc::default(),
        setting,
        connector,
    };
    let lanes: Vec<_> = (0..lanes)
        .map(|lane| lab.lane(lane, WARMUP + rounds))
        .collect::<Result<_, _>>()?;
    let opens = rounds * lanes.len() as u64;
    // The lanes, and this thread, which times them.
    let gate = Barrier::new(lanes.len() + 1);
    let mut start = None;
    let mut window = Duration::ZERO;
    let ranges = std::thread::scope(|scope| -> Result<Vec<Range>, Failure> {
        let gate = &gate;
        let running: Vec<_> = lanes
            .iter()
            .map(|jobs| scope.spawn(move || lane(jobs, gate)))
            .collect();
        for round in 0..WARMUP + rounds {
            if round == WARMUP {
                let before = (peer.restart(), dropped(), lab.asked.load(Relaxed));
                start = Some(before);
                phases.open_window();
            }
            gate.wait();
            gate.wait();
        }
        window = phases.close_window();
        running
            .into_iter()
            .map(|lane| lane.join().map_err(|_| "a lane panicked".to_owned())?)
            .collect()
    })?;
    let (before, drops, asked) = start.ok_or("no round was run")?;
    let (before, drops) = (before?, dropped()? - drops?);
    let after = peer.counts()?;
    let route = if lab.connector == "connect" {
        "connect"
    } else {
        "direct"
    };
    after.all_by(&before, route, opens)?;
    let accepted = after.since(&before, "accepted");
    if accepted != opens {
        return Err(format!("{opens} requests on {accepted} connections"));
    }
    let most = after.get("dns_most");
    if lab.setting == "dns" && lab.connector == "http" && most <= SHARED {
        return Err(format!("only {most} names were looked up at a time"));
    }
    if lab.setting == "delay" {
        is_silent(ports.pair)?;
        if drops < opens {
            return Err(format!("{drops} of {opens} opens tried the silent address"));
        }
    }
    drop(peer);
    phases.finish(report);
    report.put("setting", &lab.setting);
    report.put("connector", &lab.connector);
    report.put("rounds", rounds);
    report.put("lanes", lanes.len());
    report.put("opens", opens);
    report.put(
        "ms_per_round",
        format!("{:.3}", window.as_secs_f64() * 1e3 / rounds as f64),
    );
    let least = ranges.iter().map(|range| range.0).min().unwrap_or_default();
    let longest = ranges.iter().map(|range| range.1).max().unwrap_or_default();
    report.put("open_ms_min", millis(least));
    report.put("open_ms_max", millis(longest));
    report.put("resolver_calls", lab.asked.load(Relaxed) - asked);
    for name in ["dns_a", "dns_aaaa", "dns_other", "dns_names"] {
        report.put(name, after.since(&before, name));
    }
    report.put("dns_most", most);
    report.put("silent_drops", drops);
    report.put("knob_dns_delay_ms", DNS_DELAY.as_millis());
    report.put("knob_attempt_delay_ms", ATTEMPT_DELAY.as_millis());
    Ok(())
}

/// Opens one connection a round, with all other lanes. A lane that has failed
/// goes on to the gate, or the others would wait for it.
fn lane(jobs: &[Job], gate: &Barrier) -> Result<Range, Failure> {
    let mut range = (Duration::MAX, Duration::ZERO);
    let mut failure = None;
    for (round, job) in (0..).zip(jobs) {
        gate.wait();
        if failure.is_none() {
            let started = Instant::now();
            failure = exchange(&job.client, &job.url).err();
            let took = started.elapsed();
            if round >= WARMUP {
                range = (range.0.min(took), range.1.max(took));
            }
        }
        gate.wait();
    }
    failure.map_or(Ok(range), Err)
}
