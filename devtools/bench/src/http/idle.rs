//! `http-idle --protocol h1|h2 --connections N --seconds S --deadline
//! no|yes`: N pooled client connections to the loopback peer, held idle
//! for a fixed observation time with no request in flight (PERF-007).
//!
//! Every deadline the client could hold on an idle connection is pushed
//! past the window, so that the only wake left is the session tick's
//! fallback (`now + total_timeout.max(1s)`), which re-arms itself on every
//! tick whether or not anything is pending:
//!
//! * the pool's idle expiry and the exchange idle timeout are a day beyond
//!   the observation;
//! * the HTTP/2 keepalive ping is off, and so is TCP keepalive;
//! * `total_timeout` is one second, the fallback's floor, so the fallback
//!   fires once a second per connection; the setup requests carry their
//!   own timeout, so the short total bounds none of them.
//!
//! The values are in the result as `knob_*`. A client that arms nothing
//! for an idle connection shows no timers in the window; today's shows
//! about one per connection per second.
//!
//! The client's `Clock` is a counting wrapper over the system clock
//! (`clock.rs`), so the window's timer constructions, cancellations
//! (including replacements), completions and polls are counted where the
//! client asks for them. The process's CPU time and voluntary context
//! switches over the window are read from procfs; the peer is another
//! process, so they are the client's alone (its pump threads, the async-io
//! reactor that drives their timers, and this thread's one sleep). With
//! `--deadline no` the pump threads' own figures are reported too.
//!
//! `--deadline yes` adds one genuine pending deadline: one more connection
//! carries a request the peer never answers, with a head timeout of half
//! the observation. A client that drops wakes it needs fails that request
//! late, or by its total-timeout backstop instead of its head timeout,
//! which this arm reports, and refuses: an arm whose deadline did not fire
//! as a head timeout fails.
//!
//! Every count is read when the window closes, before the client is
//! dropped. Teardown then drops it and waits for its pump threads to end;
//! `shutdown_ms` is that wait. The bench runs one iteration and its record
//! is the result: the window is a fixed observation, not a ranked wall.

use super::clock::{CountingClock, Timers};
use super::{HOLD_PATH, Peer, Wire, choice_or, config, finish};
use crate::common::{Args, Failure, Markers, Outcome, Phases, ProcStat, Report, millis};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};
use straumr_http::{BlockingClient, ClientLimits, ErrorKind, IdlePool, NonZeroDuration, Request};

/// The session pump's thread name, which counts live connections.
const PUMP: &str = "straumr-http";

/// The fallback's floor: what `total_timeout` is set to.
const TOTAL: Duration = Duration::from_secs(1);

/// How far beyond the observation every other deadline lies.
const BEYOND: Duration = Duration::from_secs(24 * 3600);

/// The setup requests' own budget, in place of the short total.
const SETUP_TIMEOUT: Duration = Duration::from_secs(120);

/// The held request's total-timeout backstop beyond the observation.
const BACKSTOP: Duration = Duration::from_secs(30);

/// Time for the pumps to finish their last exchange's work and go idle
/// before the window opens.
const SETTLE: Duration = Duration::from_millis(250);

/// How long teardown waits for the pumps to end.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(10);

const MAX_CONNECTIONS: u64 = 4096;

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let wire = Wire::parse(args)?;
    let connections = args.u64_or("connections", 100)?;
    if connections == 0 || connections > MAX_CONNECTIONS {
        return Err(format!("--connections {connections}: 1 to {MAX_CONNECTIONS}"));
    }
    let seconds = args.u64_or("seconds", 60)?;
    if seconds == 0 {
        return Err("--seconds must be positive".to_owned());
    }
    let deadline = choice_or(args, "deadline", &["no", "yes"], "no")? == "yes";
    let observation = Duration::from_secs(seconds);
    // The held request takes one of the opened connections.
    let opened = connections + u64::from(deadline);
    let opened_usize = usize::try_from(opened).map_err(|e| e.to_string())?;

    let mut phases = Phases::start(markers);
    let peer = Peer::start(wire, false)?;
    let timers = Arc::new(Timers::default());
    let dialed = Arc::new(AtomicU64::new(0));
    let beyond = observation + BEYOND;
    let pool_timeout = NonZeroDuration::new(beyond).ok_or("zero pool timeout")?;
    let pool_size = NonZeroUsize::new(opened_usize).ok_or("no connections")?;
    let base = config(wire, &dialed);
    let cfg = straumr_http::Config {
        clock: Arc::new(CountingClock::new(&timers)),
        idle_pool: Some(IdlePool {
            timeout: pool_timeout,
            max_per_host: pool_size,
        }),
        max_connections_per_host: opened_usize,
        idle_timeout: beyond,
        total_timeout: TOTAL,
        tcp_keepalive: None,
        limits: ClientLimits {
            // One stream per HTTP/2 connection, so N concurrent requests
            // open N connections as they do on HTTP/1.1.
            h2_streams: 1,
            connections: opened_usize.max(ClientLimits::default().connections),
            ..ClientLimits::default()
        },
        ..base
    };
    let knob_tick_fallback = cfg.total_timeout.max(Duration::from_secs(1));
    let knob_idle_pool = cfg.idle_pool.map(|pool| pool.timeout.get());
    let knob_idle_timeout = cfg.idle_timeout;
    let knob_total = cfg.total_timeout;
    let client = BlockingClient::try_new(cfg).map_err(|e| format!("client: {e}"))?;
    open(&client, &peer.url("/"), opened_usize, wire)?;
    if dialed.load(Relaxed) != opened {
        return Err(format!(
            "opening {opened} connections dialed {}",
            dialed.load(Relaxed)
        ));
    }
    let hold = if deadline {
        Some(Hold::start(&client, &peer.url(HOLD_PATH), observation)?)
    } else {
        None
    };
    std::thread::sleep(SETTLE);
    let (pumps_before, live) = ProcStat::threads_named(PUMP)?;
    let process_before = ProcStat::process()?;
    let timers_before = timers.snapshot();

    phases.open_window();
    std::thread::sleep(observation);
    let window = phases.close_window();

    let timers_window = timers.snapshot().since(timers_before);
    let process_window = ProcStat::process()?.since(process_before);
    let (pumps_after, live_after) = ProcStat::threads_named(PUMP)?;
    let dialed_total = dialed.load(Relaxed);
    let held = hold.map(Hold::finish).transpose()?;
    drop(client);
    let shutdown = Instant::now();
    let mut left = live_after;
    while left > 0 && shutdown.elapsed() < SHUTDOWN_LIMIT {
        std::thread::sleep(Duration::from_millis(1));
        left = ProcStat::threads_named(PUMP)?.1;
    }
    let shutdown_time = shutdown.elapsed();
    drop(peer);
    phases.finish(report);

    report.put("protocol", wire.name());
    report.put("connections", connections);
    report.put("deadline", if deadline { "yes" } else { "no" });
    report.put("connections_dialed", dialed_total);
    report.put("live_connections", live);
    report.put("live_connections_after", live_after);
    report.put("observation_s", seconds);
    report.put("knob_total_timeout_ms", knob_total.as_millis());
    report.put("knob_tick_fallback_ms", knob_tick_fallback.as_millis());
    report.put("knob_idle_timeout_ms", knob_idle_timeout.as_millis());
    if let Some(pool) = knob_idle_pool {
        report.put("knob_idle_pool_timeout_ms", pool.as_millis());
    }
    report.put("knob_ping_interval", "off");
    report.put("knob_tcp_keepalive", "off");
    report.put("timers_armed", timers_window.armed);
    report.put("timers_cancelled", timers_window.cancelled);
    report.put("timers_fired", timers_window.fired);
    report.put("timer_polls", timers_window.polls);
    report.put("clock_reads", timers_window.reads);
    process_window.put(report, "process_");
    if !deadline {
        // The held connection ends mid-window, and a thread that ended is
        // missing from the second sum, so the pumps' own figures are only
        // a difference when the set of threads is the same at both ends.
        pumps_after.since(pumps_before).put(report, "pump_");
    }
    // Rates per idle connection-second, over the window as measured.
    let per = connections as f64 * window.as_secs_f64();
    let rate = |n: u64| format!("{:.6}", n as f64 / per);
    report.put("timers_armed_per_conn_s", rate(timers_window.armed));
    report.put("timers_fired_per_conn_s", rate(timers_window.fired));
    report.put("timer_polls_per_conn_s", rate(timers_window.polls));
    report.put("voluntary_switches_per_conn_s", rate(process_window.voluntary));
    report.put("cpu_ticks_per_conn_s", rate(process_window.utime + process_window.stime));
    if let Some(held) = held {
        let expected = observation / 2;
        report.put("deadline_kind", "head_timeout");
        report.put("deadline_expected_ms", millis(expected));
        report.put("deadline_fired_ms", millis(held));
        let late = held.as_secs_f64() * 1e3 - expected.as_secs_f64() * 1e3;
        report.put("deadline_late_ms", format!("{late:.3}"));
    }
    report.put("shutdown_ms", millis(shutdown_time));
    report.put("shutdown_pumps_left", left);
    Ok(())
}

/// Opens `count` connections: `count` concurrent requests, each holding its
/// connection by leaving its body unread until all have their heads, so no
/// request can reuse another's connection. Each then reads its body, which
/// returns its connection to the pool, idle.
fn open(client: &BlockingClient, url: &str, count: usize, wire: Wire) -> Outcome {
    let barrier = Barrier::new(count);
    std::thread::scope(|scope| {
        let openers: Vec<_> = (0..count)
            .map(|_| {
                scope.spawn(|| -> Outcome {
                    let sent = Request::get(url)
                        .map_err(|e| format!("{url}: {e}"))
                        .and_then(|mut request| {
                            request.timeout = Some(SETUP_TIMEOUT);
                            client.send(request).map_err(|e| format!("open: {e}"))
                        });
                    // Every opener reaches the barrier, failed or not, so
                    // none waits for one that never comes.
                    barrier.wait();
                    let mut sink = [0; 64];
                    finish(&mut sent?, wire, &mut sink)
                })
            })
            .collect();
        for opener in openers {
            opener
                .join()
                .map_err(|_| "a connection opener panicked".to_owned())??;
        }
        Ok(())
    })
}

/// The `--deadline yes` request: sent to the path the peer never answers,
/// with a head timeout of half the observation.
struct Hold {
    thread: std::thread::JoinHandle<(Duration, Result<(), straumr_http::Error>)>,
}

impl Hold {
    fn start(client: &BlockingClient, url: &str, observation: Duration) -> Result<Self, Failure> {
        let mut request = Request::get(url).map_err(|e| format!("{url}: {e}"))?;
        request.head_timeout = Some(observation / 2);
        request.timeout = Some(observation + BACKSTOP);
        let client = client.clone();
        let thread = std::thread::Builder::new()
            .name("held-request".into())
            .spawn(move || {
                let started = Instant::now();
                let result = client.send(request).map(drop);
                (started.elapsed(), result)
            })
            .map_err(|e| e.to_string())?;
        Ok(Self { thread })
    }

    /// When the request failed, after it was sent; an error unless it
    /// failed by its head timeout.
    fn finish(self) -> Result<Duration, Failure> {
        let (elapsed, result) = self
            .thread
            .join()
            .map_err(|_| "the held request's thread panicked".to_owned())?;
        match result {
            Ok(()) => Err("the held request was answered".to_owned()),
            Err(e) if e.kind() == ErrorKind::HeadTimeout => Ok(elapsed),
            Err(e) => Err(format!(
                "the held request's head deadline did not fire: it failed after {} with {e}",
                millis(elapsed)
            )),
        }
    }
}
