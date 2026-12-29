//! `http-callers`: callers that share one client and send one request after
//! another until a common number is done.
//!
//! With `--dial stalled` (HTTP/2) all of them share the places of one
//! connection for the whole window: a further caller has begun a second dial
//! that does not come back, and the pool lets nobody else dial meanwhile. Setup
//! takes all places first and keeps the answers, so that this caller has to
//! dial. The places come free at the start of the window.
//!
//! `http-burst`: the callers send one request each at once, wait until every
//! answer is read, and pause. The peer answers only once all requests are
//! there, so that a burst needs all of its connections.

use super::content::Content;
use super::stats::{Latencies, per};
use super::{Agent, Bench, Driver, Files, Gate, LONG, WARMUP, Wire, count, get};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use straumr_http::Config;

/// The most callers: a loopback connection and a thread for each.
const MOST: u64 = 1024;

/// The pauses between bursts that are neither well under nor well over the second for which the
/// client keeps a connection beyond its idle limit, in milliseconds.
const UNDECIDED: std::ops::RangeInclusive<u64> = 800..=1200;

/// What a caller found.
#[derive(Default)]
struct Found {
    latencies: Latencies,
    /// Polls of the futures that send, on Tokio.
    polls: u64,
}

#[derive(Clone)]
struct Caller {
    agent: Agent,
    wire: Wire,
    url: String,
    content: Content,
}

impl Caller {
    async fn exchange(&self, buf: &mut [u8], polls: &mut u64) -> Outcome {
        let mut send = pin!(self.agent.send(get(&self.url)?));
        let answer = std::future::poll_fn(|cx| {
            *polls += 1;
            send.as_mut().poll(cx)
        });
        let mut answer = answer.await.map_err(|e| format!("send: {e}"))?;
        answer.check(self.wire)?;
        answer.finish(&self.content, buf).await?;
        Ok(())
    }

    /// Sends until `left` runs out.
    async fn work(self, left: Arc<AtomicU64>, gate: Arc<Gate>) -> Result<Found, Failure> {
        let mut found = Found::default();
        let mut buf = vec![0; 16 * 1024];
        gate.pass().await;
        while left
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            let begun = Instant::now();
            self.exchange(&mut buf, &mut found.polls).await?;
            found.latencies.add(begun.elapsed());
        }
        Ok(found)
    }
}

/// Room for this many callers with a connection each, and the limits that a
/// workload sets.
fn configure(config: &mut Config, callers: usize, streams: usize, idle: usize) {
    config.max_connections_per_host = config.max_connections_per_host.max(callers);
    config.limits.connections.0 = config.limits.connections.0.max(callers);
    config.limits.h2_streams.0 = u32::try_from(streams).unwrap_or(u32::MAX);
    if let (Some(pool), Some(idle)) = (&mut config.idle_pool, NonZeroUsize::new(idle)) {
        pool.max_per_host = idle;
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let callers = count(args, "callers", MOST)?;
    let streams = count(args, "streams", 1000)?;
    let idle = count(args, "idle", MOST)?;
    let stalled = args.choice("dial", &["free", "stalled"])? == "stalled";
    let size = args.u64("size")?;
    let requests = args.u64("requests")?;
    args.finish()?;
    crate::common::sample_budget::<u64>(args, requests, 1)?;
    crate::network::own(report)?;
    if requests == 0 {
        return Err(args.reject("--requests must be positive"));
    }
    if stalled && (!wire.h2 || streams >= callers) {
        return Err(args.reject("--dial stalled needs h2 and fewer --streams than --callers"));
    }
    // One round in which every caller has a request open at once, so that the
    // client has all the connections that it needs for that.
    let mut script = vec![("body", size.to_string())];
    if !stalled {
        script.push(("gather", callers.to_string()));
        script.push(("rounds", "1".to_owned()));
    }

    let mut phases = Phases::start(markers);
    let mut bench = Bench::start(driver, wire, &files, &script, stalled)?;
    let mut config = bench.config(&files)?;
    configure(&mut config, callers, streams, idle);
    if stalled {
        // Its timers are armed, and end nobody who waits for the whole run.
        config.connect_timeout = straumr_http::NonZeroDuration::new(LONG).ok_or("zero timeout")?;
        config.head_timeout = LONG;
        config.total_timeout = LONG;
    }
    let agent = bench.agent(config)?;
    let caller = Caller {
        agent: agent.clone(),
        wire,
        url: bench.url.clone(),
        content: Content::pattern(size),
    };
    let warm = Arc::new(AtomicU64::new(if stalled {
        WARMUP
    } else {
        callers as u64
    }));
    let crew_size = if stalled { 1 } else { callers };
    let gate = Gate::new(driver, crew_size);
    let warming = bench.engine.crew(crew_size, |_| {
        caller.clone().work(Arc::clone(&warm), Arc::clone(&gate))
    })?;
    for found in bench.engine.join(warming)? {
        found?;
    }

    // Every place is taken, and somebody has to dial.
    let mut held = Vec::new();
    let mut holder = None;
    if stalled {
        for _ in 0..streams {
            let request = bench.get()?;
            let answer = bench.engine.run(agent.send(request));
            held.push(answer.map_err(|e| format!("send: {e}"))?);
        }
        let last = caller.clone();
        holder = Some(bench.engine.crew(1, |_| {
            let last = last.clone();
            async move { last.exchange(&mut [0; 16 * 1024], &mut 0).await }
        })?);
        let begun = Instant::now();
        while bench.parked() == 0 {
            if begun.elapsed() > straumr_test_support::patience() * 3 {
                return Err("nobody dialled a second connection".to_owned());
            }
            bench.engine.run(driver.sleep(Duration::from_millis(1)));
        }
    }

    let left = Arc::new(AtomicU64::new(requests));
    let gate = Gate::new(driver, callers + 1);
    let crew = bench.engine.crew(callers, |_| {
        caller.clone().work(Arc::clone(&left), Arc::clone(&gate))
    })?;
    let before = bench.edge(0)?;

    phases.open_window();
    drop(held);
    bench.engine.run(gate.pass());
    let found = bench.engine.join(crew)?;
    let window = phases.close_window();

    let parked = bench.parked();
    let after = bench.edge(0)?;
    bench.release();
    if let Some(holder) = holder {
        for done in bench.engine.join(holder)? {
            done?;
        }
    }
    drop((caller, agent));

    let mut latencies = Latencies::default();
    let (mut polls, mut least, mut most) = (0, usize::MAX, 0);
    for found in found {
        let found = found?;
        polls += found.polls;
        least = least.min(found.latencies.len());
        most = most.max(found.latencies.len());
        latencies.append(found.latencies);
    }
    bench.put(report);
    report.put("callers", callers);
    report.put("streams", streams);
    report.put("idle", idle);
    report.put("dial", if stalled { "stalled" } else { "free" });
    report.put("size", size);
    report.put("requests", latencies.len());
    report.put("requests_per_caller_least", least);
    report.put("requests_per_caller_most", most);
    let in_flight = latencies.total().as_secs_f64() / window.as_secs_f64();
    report.put("mean_in_flight", format!("{in_flight:.2}"));
    let rate = requests as f64 / window.as_secs_f64();
    report.put("requests_per_s", format!("{rate:.0}"));
    if driver != Driver::Blocking {
        report.put("polls_per_send", per(polls, requests));
    }
    report.put("dials_held", parked);
    latencies.put(report, "");
    let span = bench.span(before, after, report)?;
    span.put(
        report,
        &[
            "accepted",
            "closed",
            "requests",
            "updates_stream",
            "settings",
        ],
    );
    report.put("peer_peak_open", span.to.get("peak_open"));
    report.put("peer_connections_used", span.to.get("used"));
    bench.finish()?;
    phases.finish(report);
    Ok(())
}

pub fn burst(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let callers = count(args, "callers", MOST)?;
    let streams = count(args, "streams", 1000)?;
    let idle = count(args, "idle", MOST)?;
    let bursts = args.u64("bursts")?;
    let pause = args.u64("pause-ms")?;
    args.finish()?;
    crate::common::sample_budget::<u64>(args, bursts, callers as u64 + 1)?;
    crate::network::own(report)?;
    if bursts == 0 {
        return Err(args.reject("--bursts must be positive"));
    }
    if UNDECIDED.contains(&pause) {
        return Err(args.reject(format!(
            "--pause-ms {pause}: about as long as an excess connection stays, so nobody can say \
             how many are dialed"
        )));
    }
    let script = [
        ("gather", callers.to_string()),
        ("rounds", u64::MAX.to_string()),
    ];

    let mut phases = Phases::start(markers);
    let mut bench = Bench::start(driver, wire, &files, &script, false)?;
    let mut config = bench.config(&files)?;
    configure(&mut config, callers, streams, idle);
    let caller = Caller {
        agent: bench.agent(config)?,
        wire,
        url: bench.url.clone(),
        content: Content::pattern(2),
    };
    let gate = Gate::new(driver, callers + 1);
    let crew = bench.engine.crew(callers, |_| {
        let (caller, gate) = (caller.clone(), Arc::clone(&gate));
        async move {
            let mut latencies = Latencies::default();
            let mut result = Ok(());
            let mut buf = [0; 64];
            // The first round is setup's. After a failure the others are not
            // left waiting: the run ends with it all the same.
            for round in 0..=bursts {
                gate.pass().await;
                let begun = Instant::now();
                if result.is_ok() {
                    result = caller.exchange(&mut buf, &mut 0).await;
                }
                if round > 0 {
                    latencies.add(begun.elapsed());
                }
                gate.pass().await;
            }
            result.map(|()| latencies)
        }
    })?;
    bench.engine.run(gate.pass());
    bench.engine.run(gate.pass());
    let first = bench.dials.tally().dials;
    let before = bench.edge(0)?;

    let mut rounds = Latencies::default();
    phases.open_window();
    bench.engine.run(async {
        for round in 0..bursts {
            if round > 0 {
                driver.sleep(Duration::from_millis(pause)).await;
            }
            let begun = Instant::now();
            gate.pass().await;
            gate.pass().await;
            rounds.add(begun.elapsed());
        }
    });
    let window = phases.close_window();

    let found = bench.engine.join(crew)?;
    let after = bench.edge(0)?;
    drop(caller);
    let mut latencies = Latencies::default();
    for found in found {
        latencies.append(found?);
    }
    bench.put(report);
    report.put("callers", callers);
    report.put("streams", streams);
    report.put("idle", idle);
    report.put("bursts", bursts);
    report.put("pause_ms", pause);
    report.put("requests", latencies.len());
    let per_connection = if wire.h2 { streams } else { 1 };
    let needed = callers.div_ceil(per_connection);
    report.put("first_dials", first);
    report.put("expected_first_dials", needed);
    // Within the second everything is still there. After it, what the pool keeps for longer.
    // Setup's burst has no pause behind it.
    let again = if pause < *UNDECIDED.start() {
        0
    } else {
        needed.saturating_sub(idle) as u64 * (bursts - 1)
    };
    report.put("expected_dials", again);
    report.put(
        "dials_per_burst",
        per(after.tally.dials - before.tally.dials, bursts),
    );
    report.put("busy_ms", crate::common::millis(rounds.total()));
    report.put(
        "busy_share",
        format!("{:.3}", rounds.total().as_secs_f64() / window.as_secs_f64()),
    );
    rounds.put(report, "burst_");
    latencies.put(report, "");
    let span = bench.span(before, after, report)?;
    span.put(report, &["accepted", "closed", "requests"]);
    bench.finish()?;
    phases.finish(report);
    Ok(())
}
