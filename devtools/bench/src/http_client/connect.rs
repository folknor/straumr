//! `http-connect`: a connection for every request, from the lookup of the name
//! to the last byte of the answer.
//!
//! `http-client-new`: clients that are made and dropped.

use super::content::Content;
use super::stats::Latencies;
use super::{Agent, Bench, Driver, Engine, Files, Gate, Wire, count, get};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use straumr_http::{Config, Direct, Resolve, Resolver, TlsPolicy};
use straumr_tls::tls::{ClientPolicy, RootCertStore, Trust};

/// Connections opened in setup.
const FIRST: u64 = 10;

/// Answers at once, and counts.
#[derive(Default)]
struct Known(AtomicU64);

impl Resolver for Known {
    fn resolve(&self, _: &str, port: u16) -> Resolve {
        self.0.fetch_add(1, Relaxed);
        Box::pin(async move { Ok(vec![([127, 0, 0, 1], port).into()]) })
    }
}

#[derive(Default)]
struct Found {
    making: Duration,
}

/// The one client, or what to make each from.
#[derive(Clone)]
enum Source {
    Shared(Agent),
    Fresh(Box<Config>),
}

#[derive(Clone)]
struct Caller {
    driver: Driver,
    source: Source,
    wire: Wire,
    url: String,
}

impl Caller {
    async fn connect(&self, found: &mut Found) -> Result<Duration, Failure> {
        let fresh;
        let agent = match &self.source {
            Source::Shared(agent) => agent,
            Source::Fresh(config) => {
                let begun = Instant::now();
                fresh = Agent::new(self.driver, Config::clone(config))?;
                found.making += begun.elapsed();
                &fresh
            }
        };
        let begun = Instant::now();
        let answer = agent.send(get(&self.url)?).await;
        let mut answer = answer.map_err(|e| format!("send: {e}"))?;
        answer.check(self.wire)?;
        answer.finish(&Content::pattern(2), &mut [0; 64]).await?;
        Ok(begun.elapsed())
    }

    async fn work(self, latencies: Arc<Latencies>, gate: Arc<Gate>) -> Result<Found, Failure> {
        let mut found = Found::default();
        gate.pass().await;
        while let Some(index) = latencies.claim() {
            latencies.record(index, self.connect(&mut found).await?);
        }
        Ok(found)
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let lookup = args.choice("lookup", &["pinned", "custom", "system"])?;
    let shared = args.choice("client", &["shared", "fresh"])? == "shared";
    let callers = count(args, "callers", 256)?;
    let connections = args.u64("connections")?;
    args.finish()?;
    crate::common::sample_budget::<u64>(args, connections, 1)?;
    crate::network::own(report)?;
    if connections == 0 {
        return Err(args.reject("--connections must be positive"));
    }

    let mut phases = Phases::start(markers);
    let mut bench = Bench::start(driver, wire, &files, &[], false)?;
    let mut config = bench.config(&files)?;
    // Each request then has a connection of its own, also in HTTP/2, where no
    // caller waits for the dial of another either.
    config.idle_pool = None;
    // Twice as many: one that is closing still counts.
    config.max_connections_per_host = straumr_http::ConnectionsPerHost::new(
        config.max_connections_per_host.get().max(callers * 2),
    )
    .map_err(|error| error.to_string())?;
    config.limits.connections =
        straumr_http::ConnectionCount::new(config.limits.connections.get().max(callers * 2))
            .map_err(|error| error.to_string())?;
    if lookup != "pinned" {
        config.addresses.clear();
    }
    let known = Arc::<Known>::default();
    if lookup == "custom" {
        config.dial.resolver = Some(Arc::<Known>::clone(&known));
    }
    let caller = Caller {
        driver,
        source: if shared {
            Source::Shared(bench.agent(config)?)
        } else {
            Source::Fresh(Box::new(config))
        },
        wire,
        url: bench.url.clone(),
    };
    bench.engine.run(async {
        for _ in 0..FIRST {
            caller.connect(&mut Found::default()).await?;
        }
        Ok::<(), Failure>(())
    })?;
    let latencies = Latencies::new(connections);
    let gate = Gate::new(driver, callers + 1);
    let crew = bench.engine.crew(callers, |_| {
        caller
            .clone()
            .work(Arc::clone(&latencies), Arc::clone(&gate))
    })?;
    let before = bench.edge(0)?;
    let resolved = known.0.load(Relaxed);

    phases.open_window();
    bench.engine.run(gate.pass());
    let found = bench.engine.join(crew)?;
    let window = phases.close_window();

    let resolved = known.0.load(Relaxed) - resolved;
    let after = bench.edge(0)?;
    drop(caller);
    let mut making = Duration::ZERO;
    for found in found {
        let found = found?;
        making += found.making;
    }
    bench.put(report);
    report.put("lookup", lookup);
    report.put("client", if shared { "shared" } else { "fresh" });
    report.put("callers", callers);
    report.put("connections", latencies.len());
    report.put("resolver_calls", resolved);
    let rate = connections as f64 / window.as_secs_f64();
    report.put("connections_per_s", format!("{rate:.0}"));
    let each = making.as_secs_f64() * 1e6 / connections as f64;
    report.put("client_new_us", format!("{each:.3}"));
    latencies.put(report, "")?;
    let span = bench.span(before, after, report)?;
    span.put(report, &["accepted", "requests"]);
    bench.finish()?;
    phases.finish(report);
    Ok(())
}

pub fn create(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = Driver::parse(args)?;
    let trust = args.choice("trust", &["default", "mozilla", "unchecked"])?;
    let clients = args.u64("clients")?;
    args.finish()?;
    if clients == 0 {
        return Err(args.reject("--clients must be positive"));
    }

    let mut phases = Phases::start(markers);
    let engine = Engine::new(driver)?;
    let policy = match trust.as_str() {
        "mozilla" => TlsPolicy::with_trust(
            Trust::roots(RootCertStore::mozilla()).map_err(|e| format!("roots: {e:?}"))?,
        ),
        "unchecked" => TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates()),
        _ => TlsPolicy::default(),
    };
    // A policy that cannot be used is refused here, or the check that is
    // measured does not take place at all.
    let broken = TlsPolicy::default()
        .with_client_policy(ClientPolicy::private())
        .map_err(|e| e.to_string())?
        .require_extended_master_secret(false);
    let config = |policy: &TlsPolicy| Config {
        connector: Arc::new(Direct(policy.clone())),
        ..Config::default()
    };
    if Agent::new(driver, config(&broken)).is_ok() {
        return Err("a client was made with a TLS policy that cannot be used".to_owned());
    }
    let make = |n: u64| {
        for _ in 0..n {
            drop(std::hint::black_box(Agent::new(driver, config(&policy))?));
        }
        Ok::<(), Failure>(())
    };
    engine.run(async { make(clients.min(1000)) })?;

    phases.open_window();
    engine.run(async { make(clients) })?;
    let window = phases.close_window();

    drop(engine);
    phases.finish(report);
    report.put("driver", driver.name());
    report.put("trust", trust);
    report.put("clients", clients);
    let each = window.as_secs_f64() * 1e6 / clients as f64;
    report.put("us_per_client", format!("{each:.3}"));
    Ok(())
}
