//! `http-idle --protocol h1|h2 --connections N --seconds S --deadline
//! no|yes`: N pooled client connections to the loopback peer, held idle
//! for a fixed observation time with no request in flight.
//!
//! The session pump used to schedule its next wake at
//! `now + total_timeout.max(1s)` even when no deadline needed it. On waking
//! it could replace the old timer before polling it again. That showed up
//! as one new timer per connection per second with zero completions.
//!
//! Keep `total_timeout` at the old one-second floor for comparison.
//! Setup requests have their own timeout. Pool expiry and the exchange
//! idle timeout lie a day beyond the window, with HTTP/2 pings and TCP
//! keepalive disabled. An idle pump should arm no new timer in the window.
//!
//! The client's `Clock` is a counting wrapper over the system clock
//! (`clock.rs`), so the window's timer constructions, cancellations
//! (including replacements), completions and polls are counted where the
//! client asks for them. CPU time and context switches over the window come
//! from the sidecar's WINDOW_START..WINDOW_END phase (`avg_cores`,
//! `vol_cs_delta`, `nonvol_cs_delta`); the peer is another process, so they
//! are the client's alone (its pump threads, the async-io reactor that
//! drives their timers, and this thread's one sleep).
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
//! `shutdown_ms` is that wait. The bench runs one iteration; its record
//! and the sidecar's window phase are the result: the window is a fixed
//! observation, not a ranked wall.

use super::{Peer, Wire, config, finish};
use crate::common::{Args, Failure, Outcome, Report, millis};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};
use straumr_bench::clock::{CountingClock, Timers};
use straumr_bench::figure::field;
use straumr_bench::procfs::threads_with_prefix;
use straumr_http::{BlockingClient, ClientLimits, ErrorKind, IdlePool, NonZeroDuration, Request};

/// The session pump's thread name, which counts live connections.
const PUMP: &str = straumr_host::ThreadRole::HTTP_PREFIX;

/// Set `total_timeout` to the former periodic wake interval's lower bound.
const TOTAL: Duration = Duration::from_secs(1);

/// How far beyond the observation every other deadline lies.
const BEYOND: Duration = crate::common::DISTANT;

/// The setup requests' own budget, in place of the short total.
const SETUP_TIMEOUT: Duration = Duration::from_secs(120);

/// The held request's total-timeout backstop beyond the observation.
const BACKSTOP: Duration = Duration::from_secs(30);

/// Time for the pumps to finish their last exchange's work and go idle
/// before the window opens.
const SETTLE: Duration = Duration::from_millis(250);

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let wire = Wire::parse(args)?;
    let connections = args.u64("connections")?;
    let seconds = args.u64("seconds")?;
    let deadline = args.string("deadline")? == "yes";
    args.finish()?;
    let observation = Duration::from_secs(seconds);
    // The held request takes one of the opened connections.
    let opened = connections + u64::from(deadline);
    let opened_usize = usize::try_from(opened).map_err(|e| e.to_string())?;

    let peer = Peer::start(wire, "--idle", &opened.to_string())?;
    let timers = Arc::new(Timers::default());
    let dialed = Arc::new(AtomicU64::new(0));
    let beyond = observation + BEYOND;
    let pool_timeout = NonZeroDuration::new(beyond).ok_or("zero pool timeout")?;
    let pool_size = NonZeroUsize::new(opened_usize).ok_or("no connections")?;
    let base = config(wire, &dialed);
    let cfg = straumr_http::Config {
        clock: Some(straumr_base::Shared::new(Arc::new(CountingClock::new(
            straumr_http::SystemClock,
            &timers,
        )))),
        idle_pool: Some(IdlePool {
            timeout: straumr_base::time::Timeout::After(pool_timeout),
            max_per_host: pool_size,
        }),
        max_connections_per_host: straumr_http::ConnectionsPerHost::new(opened_usize)
            .map_err(|error| error.to_string())?,
        idle_timeout: straumr_base::time::Timeout::After(beyond),
        total_timeout: straumr_base::time::Timeout::After(TOTAL),
        dial: straumr_dial::DialOptions {
            keepalive: straumr_base::time::Timeout::Off,
            ..Default::default()
        },
        limits: {
            let mut limits = ClientLimits::default();
            // One stream per connection forces N concurrent requests to open N connections.
            limits
                .h2_streams(straumr_http::StreamCount(1))
                .map_err(|error| error.to_string())?;
            limits.connections =
                straumr_http::ConnectionCount::new(opened_usize.max(limits.connections.get()))
                    .map_err(|error| error.to_string())?;
            limits
        },
        ..base
    };
    let knob_idle_pool = cfg.idle_pool.map(|pool| pool.timeout.get());
    let knob_idle_timeout = cfg.idle_timeout;
    let knob_total = cfg.total_timeout;
    let client = BlockingClient::try_new(cfg).map_err(|e| format!("client: {e}"))?;
    open(&client, &peer.url("/"), opened_usize, wire)?;
    if dialed.load(Relaxed) != opened {
        return Err(format!(
            "opening {opened} connections dialed {}",
            dialed.load(Relaxed)
        )
        .into());
    }
    let hold = if deadline {
        Some(Hold::start(&client, &peer.url("/hold"), observation)?)
    } else {
        None
    };
    std::thread::sleep(SETTLE);
    // Prove the external name still selects every pump before using a
    // falling count as evidence of retirement, even on a direct invocation.
    let live = threads_with_prefix(PUMP)?;
    if live != opened {
        return Err(format!("expected {opened} live {PUMP} threads, found {live}").into());
    }
    let timers_before = timers.snapshot();

    let measuring = setup.open();
    std::thread::sleep(observation);
    let measured = measuring.close();
    let window = measured.duration();

    let timers_window = timers.snapshot().since(timers_before);
    let live_after = threads_with_prefix(PUMP)?;
    let dialed_total = dialed.load(Relaxed);
    let held = hold.map(Hold::finish).transpose()?;
    drop(client);
    let shutdown = Instant::now();
    let mut left = live_after;
    while left > 0 && shutdown.elapsed() < crate::process::Step::Drain.limit() {
        std::thread::sleep(Duration::from_millis(1));
        left = threads_with_prefix(PUMP)?;
    }
    let shutdown_time = shutdown.elapsed();
    peer.finish()?;
    let finished = measured.finish(report);

    report.describe(field::ASKED_PROTOCOL, wire.name());
    report.measure(field::ASKED_CONNECTIONS, connections);
    report.describe(field::DEADLINE, if deadline { "yes" } else { "no" });
    report.measure(field::CONNECTIONS_DIALED, dialed_total);
    report.measure(field::LIVE_CONNECTIONS, live);
    report.measure(field::LIVE_CONNECTIONS_AFTER, live_after);
    report.measure(field::OBSERVATION_S, window.as_secs_f64());
    report.measure(
        field::KNOB_TOTAL_TIMEOUT_MS,
        knob_total.expect("finite test budget").as_millis(),
    );
    report.measure(
        field::KNOB_IDLE_TIMEOUT_MS,
        knob_idle_timeout.expect("finite test budget").as_millis(),
    );
    if let Some(pool) = knob_idle_pool {
        report.measure(
            field::KNOB_IDLE_POOL_TIMEOUT_MS,
            pool.expect("finite test budget").as_millis(),
        );
    }
    report.measure(field::TIMERS_ARMED, timers_window.armed);
    report.measure(field::TIMERS_CANCELLED, timers_window.cancelled);
    report.measure(field::TIMERS_FIRED, timers_window.fired);
    report.measure(field::TIMER_POLLS, timers_window.polls);
    report.measure(field::CLOCK_READS, timers_window.reads);
    // Rates per idle connection-second, over the window as measured.
    let per = connections as f64 * window.as_secs_f64();
    let rate = |n: u64| n as f64 / per;
    report.measure(field::TIMERS_ARMED_PER_CONN_S, rate(timers_window.armed));
    report.measure(field::TIMERS_FIRED_PER_CONN_S, rate(timers_window.fired));
    report.measure(field::TIMER_POLLS_PER_CONN_S, rate(timers_window.polls));
    if let Some(held) = held {
        let expected = observation / 2;
        report.describe(field::DEADLINE_KIND, "head_timeout");
        report.measure(field::DEADLINE_EXPECTED_MS, millis(expected));
        report.measure(field::DEADLINE_FIRED_MS, millis(held));
        let late = held.as_secs_f64() * 1e3 - expected.as_secs_f64() * 1e3;
        report.measure(field::DEADLINE_LATE_MS, late);
    }
    report.measure(field::SHUTDOWN_MS, millis(shutdown_time));
    report.measure(field::SHUTDOWN_PUMPS_LEFT, left);
    Ok(finished)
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
                        .timeout(SETUP_TIMEOUT)
                        .build()
                        .map_err(|e| format!("{url}: {e}"))
                        .and_then(|request| client.send(request).map_err(|e| format!("open: {e}")));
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

/// The `--deadline yes` request arrives after the peer's only setup round,
/// with a head timeout of half the observation.
struct Hold {
    thread: std::thread::JoinHandle<(Duration, Result<(), straumr_http::Error>)>,
}

impl Hold {
    fn start(client: &BlockingClient, url: &str, observation: Duration) -> Result<Self, Failure> {
        let request = Request::get(url)
            .head_timeout(observation / 2)
            .timeout(observation + BACKSTOP)
            .build()
            .map_err(|e| format!("{url}: {e}"))?;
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
            Ok(()) => Err("the held request was answered".to_owned().into()),
            Err(e) if e.kind() == ErrorKind::HeadTimeout => Ok(elapsed),
            Err(e) => Err(format!(
                "the held request's head deadline did not fire: it failed after {} with {e}",
                millis(elapsed)
            )
            .into()),
        }
    }
}
