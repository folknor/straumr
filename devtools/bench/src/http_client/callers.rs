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

use straumr_bench::wire::Version;

use super::content::Content;
use super::stats::{Latencies, per};
use super::{Agent, Bench, Driver, Files, Gate, LONG, WARMUP, Wire, count, get};
use crate::common::{Args, Failure, Outcome, Report};
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_http::Config;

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

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let callers = count(args, "callers")?;
    let streams = count(args, "streams")?;
    let idle = count(args, "idle")?;
    let stalled = args.string("dial")? == "stalled";
    let size = args.u64("size")?;
    let requests = args.u64("requests")?;
    args.finish()?;
    straumr_bench::stats::sample_budget::<u64>(args, requests, 1)?;
    // One round in which every caller has a request open at once, so that the
    // client has all the connections that it needs for that.
    let mut script = vec![("body", size.to_string())];
    if !stalled {
        script.push(("gather", callers.to_string()));
        script.push(("rounds", "1".to_owned()));
    }

    let mut bench = Bench::start(driver, wire, &files, &script, stalled)?;
    let mut config = bench.config(&files)?;
    configure(&mut config, callers, streams, idle)?;
    if stalled {
        // Its timers are armed, and end nobody who waits for the whole run.
        config.connect_timeout = straumr_base::time::Timeout::After(
            straumr_http::NonZeroDuration::new(LONG).ok_or("zero timeout")?,
        );
        config.head_timeout = straumr_base::time::Timeout::After(LONG);
        config.total_timeout = straumr_base::time::Timeout::After(LONG);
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
            if begun.elapsed() > crate::process::Step::Reply.limit() {
                return Err("nobody dialled a second connection".to_owned().into());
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

    let measuring = setup.open();
    drop(held);
    bench.engine.run(gate.pass());
    let found = bench.engine.join(crew)?;
    let measured = measuring.close();
    let window = measured.duration();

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
    report.measure(field::CALLERS, callers);
    report.measure(field::STREAMS, streams);
    report.measure(field::IDLE, idle);
    report.describe(field::DIAL, if stalled { "stalled" } else { "free" });
    report.measure(field::SIZE, size);
    report.measure(field::OBSERVED_REQUESTS, latencies.len());
    report.measure(field::REQUESTS_PER_CALLER_LEAST, least);
    report.measure(field::REQUESTS_PER_CALLER_MOST, most);
    let in_flight = latencies.total().as_secs_f64() / window.as_secs_f64();
    report.measure(field::MEAN_IN_FLIGHT, in_flight);
    let rate = requests as f64 / window.as_secs_f64();
    report.measure(field::REQUESTS_PER_S, rate);
    if driver != Driver::Blocking {
        report.measure(field::POLLS_PER_SEND, per(polls, requests));
    }
    report.measure(field::DIALS_HELD, parked);
    latencies.put(report, "")?;
    let span = bench.span(&before, after, report)?;
    super::stats::put!(
        span,
        report,
        accepted,
        closed,
        requests,
        updates_stream,
        settings,
    );
    report.measure(field::PEER_PEAK_OPEN, span.to.counts.peak_open);
    report.measure(field::PEER_CONNECTIONS_USED, span.to.counts.used);
    bench.finish()?;
    let finished = measured.finish(report);
    Ok(finished)
}

pub fn burst(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let callers = count(args, "callers")?;
    let streams = count(args, "streams")?;
    let idle = count(args, "idle")?;
    let bursts = args.u64("bursts")?;
    let pause = args.u64("pause-ms")?;
    args.finish()?;
    straumr_bench::stats::sample_budget::<u64>(args, bursts, callers as u64 + 1)?;
    let script = [
        ("gather", callers.to_string()),
        ("rounds", u64::MAX.to_string()),
    ];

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
    let measuring = setup.open();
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
    let measured = measuring.close();
    let window = measured.duration();

    let found = bench.engine.join(crew)?;
    let after = bench.edge(0)?;
    drop(caller);
    for found in found {
        found?;
    }
    bench.put(report);
    report.measure(field::CALLERS, callers);
    report.measure(field::STREAMS, streams);
    report.measure(field::IDLE, idle);
    report.measure(field::BURSTS, bursts);
    report.measure(field::PAUSE_MS, pause);
    report.measure(field::OBSERVED_REQUESTS, latencies.len());
    let per_connection = if wire.version == Version::H2 {
        streams
    } else {
        1
    };
    let needed = callers.div_ceil(per_connection);
    report.measure(field::FIRST_DIALS, first);
    report.measure(field::EXPECTED_FIRST_DIALS, needed);
    // This is the workload's expected retention policy. Changing the
    // private policy must invalidate this check and trigger recalibration.
    // Setup's burst has no pause behind it.
    let again = if pause < 1000 {
        0
    } else {
        needed.saturating_sub(idle) as u64 * (bursts - 1)
    };
    report.measure(field::EXPECTED_DIALS, again);
    report.measure(
        field::DIALS_PER_BURST,
        per(after.tally.dials - before.tally.dials, bursts),
    );
    report.measure(field::BUSY_MS, crate::common::millis(rounds.total()));
    report.measure(
        field::BUSY_SHARE,
        rounds.total().as_secs_f64() / window.as_secs_f64(),
    );
    rounds.put(report, "burst_")?;
    latencies.put(report, "")?;
    let span = bench.span(&before, after, report)?;
    super::stats::put!(span, report, accepted, closed, requests);
    bench.finish()?;
    let finished = measured.finish(report);
    Ok(finished)
}
