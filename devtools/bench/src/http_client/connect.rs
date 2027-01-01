//! `http-connect`: a connection for every request, from the lookup of the name
//! to the last byte of the answer.
//!
//! `http-client-new`: clients that are made and dropped.

use super::content::Content;
use super::stats::Latencies;
use super::{Agent, Bench, Driver, Engine, Files, Gate, Wire, count, get};
use crate::common::{Args, Failure, Report};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_dial::{Direct, Resolve, Resolver, TlsPolicy};
use straumr_http::Config;
use straumr_pki::RootCertStore;
use straumr_tls::tls::{ClientPolicy, Trust};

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

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let lookup = args.string("lookup")?;
    let shared = args.string("client")? == "shared";
    let callers = count(args, "callers")?;
    let connections = args.u64("connections")?;
    args.finish()?;
    straumr_bench::stats::sample_budget::<u64>(args, connections, 1)?;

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
        config.dial.resolver = Some(straumr_base::Shared::new(Arc::<Known>::clone(&known)));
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

    let measuring = setup.open();
    bench.engine.run(gate.pass());
    let found = bench.engine.join(crew)?;
    let measured = measuring.close();
    let window = measured.duration();

    let resolved = known.0.load(Relaxed) - resolved;
    let after = bench.edge(0)?;
    drop(caller);
    let mut making = Duration::ZERO;
    for found in found {
        let found = found?;
        making += found.making;
    }
    bench.put(report);
    report.describe(field::LOOKUP, lookup);
    report.describe(field::CLIENT, if shared { "shared" } else { "fresh" });
    report.measure(field::CALLERS, callers);
    report.measure(field::OBSERVED_CONNECTIONS, latencies.len());
    report.measure(field::RESOLVER_CALLS, resolved);
    let rate = connections as f64 / window.as_secs_f64();
    report.measure(field::CONNECTIONS_PER_S, rate);
    let each = making.as_secs_f64() * 1e6 / connections as f64;
    report.measure(field::CLIENT_NEW_US, each);
    latencies.put(report, "")?;
    let span = bench.span(&before, after, report)?;
    super::stats::put!(span, report, accepted, requests);
    bench.finish()?;
    let finished = measured.finish(report);
    Ok(finished)
}

pub fn create(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let driver = Driver::parse(args)?;
    let trust = args.string("trust")?;
    let clients = args.u64("clients")?;
    args.finish()?;

    let engine = Engine::new(driver)?;
    let policy = match trust.as_str() {
        "mozilla" => TlsPolicy::with_trust(
            Trust::roots(RootCertStore::mozilla()).map_err(|e| format!("roots: {e:?}"))?,
        ),
        "unchecked" => TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates()),
        "default" => TlsPolicy::default(),
        _ => return Err(args.reject("unknown trust policy")),
    };
    // A policy that cannot be used is refused here, or the check that is
    // measured does not take place at all.
    let broken = TlsPolicy::default()
        .with_client_policy(ClientPolicy::private())
        .map_err(|e| e.to_string())?
        .require_extended_master_secret(false);
    let config = |policy: &TlsPolicy| Config {
        connector: straumr_base::Shared::new(Arc::new(Direct(policy.clone()))),
        ..Config::default()
    };
    if Agent::new(driver, config(&broken)).is_ok() {
        return Err("a client was made with a TLS policy that cannot be used"
            .to_owned()
            .into());
    }
    let make = |n: u64| {
        for _ in 0..n {
            drop(std::hint::black_box(Agent::new(driver, config(&policy))?));
        }
        Ok::<(), Failure>(())
    };
    engine.run(async { make(clients.min(1000)) })?;

    let measuring = setup.open();
    engine.run(async { make(clients) })?;
    let measured = measuring.close();
    let window = measured.duration();

    engine.report(report);
    drop(engine);
    let finished = measured.finish(report);
    report.describe(field::TRUST, trust);
    report.measure(field::CLIENTS, clients);
    let each = window.as_secs_f64() * 1e6 / clients as f64;
    report.measure(field::US_PER_CLIENT, each);
    Ok(finished)
}
