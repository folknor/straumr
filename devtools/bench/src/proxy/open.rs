//! `proxy-open --setting resolver|dns|delay --connector http|direct|connect
//! --rounds N`: requests that each open a connection, by a client that has a
//! setting for what the opening waits on.
//!
//! * `resolver`: `Config::dial.resolver` knows every name at once. Whoever asks the
//!   system instead waits [`DNS_DELAY`] for the name server.
//! * `dns`: `DialOptions::dns` allows [`LANES`] lookups at a time, and a round is
//!   that many opens at once, each for a name of its own. The pool that the
//!   process shares has room for fewer.
//! * `delay`: `DialOptions::attempt_delay` is [`ATTEMPT_DELAY`]. The endpoint is
//!   `localhost`, silent on 127.0.0.1 and live on `::1`, so every open waits that
//!   long before it tries the second address, or the default if the setting does
//!   not get there.
//!
//! The connectors: `http` is `straumr_http::straumr_dial::Direct`, which takes all three, and
//! so shows what a connector that does can reach. `direct` is `HttpConnector`
//! with a direct route, and `connect` the same through a proxy.
//!
//! The endpoint that is looked up and dialled is the origin, but for `connect`
//! the proxy: the origin then is a number and only the proxy has a name. The
//! client's resolver is asked for that too, and `resolver_calls` says so.
//!
//! The name server's counts are of the window. `dns_most` is the most names that
//! had an open question at one time: more than the shared pool allows, or the
//! `dns` setting did not get there. For `http` that is checked.

use super::isolate;
use super::peer::{CLOSE, Peer, ZONE, dropped, is_silent};
use super::support::{client, config, exchange, through};
use crate::common::{Args, Failure, Markers, Outcome, Report, millis};
use crate::common::{Origin, Unit};
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_dial::TlsPolicy;
use straumr_dial::socket::DnsPool;
use straumr_dial::{DialOptions, Direct, Resolve};
use straumr_http::{BlockingClient, Config};
use straumr_proxy::{HttpConnector, ProxyConnector, Resolver};

/// Opens at once in a round of `dns`.
const LANES: u16 = 64;
/// More than the lookups that the process shares.
const SHARED: u64 = 16;
/// How long the name server takes for an answer.
const DNS_DELAY: Duration = Duration::from_millis(20);
const ATTEMPT_DELAY: Duration = Duration::from_millis(10);
/// Rounds of setup, which start the threads that lookups run on.
const WARMUP: u64 = 2;

/// A resolver that has the answer.
struct Known(Arc<AtomicU64>);
impl straumr_dial::Resolver for Known {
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
    dial: DialOptions,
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
        let resolver: Option<Arc<dyn straumr_dial::Resolver>> = match &*self.setting {
            "resolver" => Some(Arc::new(Known(Arc::clone(&self.asked)))),
            _ => None,
        };
        client(Config {
            dial: DialOptions {
                resolver,
                ..self.dial.clone()
            },
            ..base
        })
    }
}

/// The shortest and the longest open.
type Range = (Duration, Duration);

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let setting = args.string("setting")?;
    let connector = args.string("connector")?;
    let rounds = args.u64("rounds")?;

    let (_, mut phases) = isolate::start(args, None, markers)?;
    let mut peer = Peer::start(DNS_DELAY)?;
    let ports = peer.ports;
    let lanes = if setting == "dns" { LANES } else { 1 };
    let mut dial = DialOptions::default();
    match &*setting {
        "dns" => {
            let room = NonZeroUsize::new(usize::from(LANES)).ok_or("no lanes")?;
            dial.dns = DnsPool::new(room);
        }
        "delay" => {
            dial.attempt_delay = straumr_base::time::Timeout::After(ATTEMPT_DELAY);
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
        dial,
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
    let accepted = after.since(&before, "accepted")?;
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
    peer.finish()?;
    phases.finish(report);
    report.describe(field::SETTING, &lab.setting);
    report.describe(field::CONNECTOR, &lab.connector);
    report.measure(field::ROUNDS, rounds);
    report.measure(field::LANES, lanes.len());
    report.measure(field::OPENS, opens);
    report.measure(
        field::MS_PER_ROUND,
        window.as_secs_f64() * 1e3 / rounds as f64,
    );
    let least = ranges.iter().map(|range| range.0).min().unwrap_or_default();
    let longest = ranges.iter().map(|range| range.1).max().unwrap_or_default();
    report.measure(field::OPEN_MS_MIN, millis(least));
    report.measure(field::OPEN_MS_MAX, millis(longest));
    report.measure(field::RESOLVER_CALLS, lab.asked.load(Relaxed) - asked);
    for name in ["dns_a", "dns_aaaa", "dns_other", "dns_names"] {
        report.number(
            name,
            Origin::Observed,
            Unit::Count,
            after.since(&before, name)?,
        );
    }
    report.measure(field::DNS_MOST, most);
    report.measure(field::SILENT_DROPS, drops);
    report.measure(field::KNOB_DNS_DELAY_MS, DNS_DELAY.as_millis());
    report.measure(field::KNOB_ATTEMPT_DELAY_MS, ATTEMPT_DELAY.as_millis());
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
