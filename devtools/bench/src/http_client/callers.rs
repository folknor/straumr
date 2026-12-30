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
    requests: usize,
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

    /// Sends until every sample is claimed.
    async fn work(
        self,
        latencies: Arc<Latencies>,
        gate: Arc<Gate>,
        mut buf: Vec<u8>,
    ) -> Result<Found, Failure> {
        let mut found = Found::default();
        gate.pass().await;
        while let Some(index) = latencies.claim() {
            let begun = Instant::now();
            self.exchange(&mut buf, &mut found.polls).await?;
            latencies.record(index, begun.elapsed());
            found.requests += 1;
        }
        Ok(found)
    }
}

/// Room for this many callers with a connection each, and the limits that a
/// workload sets.
fn configure(config: &mut Config, callers: usize, streams: usize, idle: usize) -> Outcome {
    config.max_connections_per_host =
        straumr_http::ConnectionsPerHost::new(config.max_connections_per_host.get().max(callers))
            .map_err(|error| error.to_string())?;
    config.limits.connections =
        straumr_http::ConnectionCount::new(config.limits.connections.get().max(callers))
            .map_err(|error| error.to_string())?;
    config
        .limits
        .h2_streams(straumr_http::StreamCount(
            u32::try_from(streams).unwrap_or(u32::MAX),
        ))
        .map_err(|error| error.to_string())?;
    if let (Some(pool), Some(idle)) = (&mut config.idle_pool, NonZeroUsize::new(idle)) {
        pool.max_per_host = idle;
    }
    Ok(())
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
    configure(&mut config, callers, streams, idle)?;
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
    let warm = Latencies::new(if stalled { WARMUP } else { callers as u64 });
    let crew_size = if stalled { 1 } else { callers };
    let gate = Gate::new(driver, crew_size);
    let warming = bench.engine.crew(crew_size, |_| {
        caller
            .clone()
            .work(Arc::clone(&warm), Arc::clone(&gate), vec![0; 16 * 1024])
    })?;
    for found in bench.engine.join(warming)? {
        found?;
    }

    drop(warm);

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

    let latencies = Latencies::new(requests);
    let gate = Gate::new(driver, callers + 1);
    let crew = bench.engine.crew(callers, |_| {
        caller.clone().work(
            Arc::clone(&latencies),
            Arc::clone(&gate),
            vec![0; 16 * 1024],
        )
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

    let (mut polls, mut least, mut most) = (0, usize::MAX, 0);
    for found in found {
        let found = found?;
        polls += found.polls;
        least = least.min(found.requests);
        most = most.max(found.requests);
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
    latencies.put(report, "")?;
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
    configure(&mut config, callers, streams, idle)?;
    let caller = Caller {
        agent: bench.agent(config)?,
        wire,
        url: bench.url.clone(),
        content: Content::pattern(2),
    };
    let gate = Gate::new(driver, callers + 1);
    let latencies = Latencies::new(bursts * callers as u64);
    let crew = bench.engine.crew(callers, |i| {
        let (caller, gate) = (caller.clone(), Arc::clone(&gate));
        let latencies = Arc::clone(&latencies);
        async move {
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
                    latencies.record(i as u64 * bursts + (round - 1), begun.elapsed());
                }
                gate.pass().await;
            }
            result
        }
    })?;
    bench.engine.run(gate.pass());
    bench.engine.run(gate.pass());
    let first = bench.dials.tally().dials;
    let before = bench.edge(0)?;

    let rounds = Latencies::new(bursts);
    phases.open_window();
    bench.engine.run(async {
        for round in 0..bursts {
            if round > 0 {
                driver.sleep(Duration::from_millis(pause)).await;
            }
            let begun = Instant::now();
            gate.pass().await;
            gate.pass().await;
            rounds.record(round, begun.elapsed());
        }
    });
    let window = phases.close_window();

    let found = bench.engine.join(crew)?;
    let after = bench.edge(0)?;
    drop(caller);
    for found in found {
        found?;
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
    rounds.put(report, "burst_")?;
    latencies.put(report, "")?;
    let span = bench.span(before, after, report)?;
    span.put(report, &["accepted", "closed", "requests"]);
    bench.finish()?;
    phases.finish(report);
    Ok(())
}
