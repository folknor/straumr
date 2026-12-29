//! `http-stale`: one request after another to a server that gives up each
//! connection after `--after` answers and does not say so.
//!
//! * `unanswered`: it closes when it has read the next request, so that every
//!   one of those is lost with its connection.
//! * `behind`: it closes right behind the answer, and the next request races
//!   that.
//!
//! The application sends a request that failed again, as it has to when the
//! client does not. With `--replay yes` the client does it once by itself, which
//! shows at the peer.

use super::content::Content;
use super::stats::Latencies;
use super::{Bench, Driver, Files, Wire, get};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};
use std::time::Instant;
use straumr_http::{Config, Dispatch, Replay};

/// Attempts at one request before the run has failed.
const ATTEMPTS: u32 = 16;

#[derive(Default)]
struct Found {
    failures: u64,
    not_sent: u64,
    unprocessed: u64,
    replays: u64,
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = Driver::parse(args)?;
    let wire = Wire {
        h2: args.choice("protocol", &["h1", "h2"])? == "h2",
        tls: false,
    };
    let close = args.choice("close", super::peer::Closes::CHOICES)?;
    let replay = args.choice("replay", &["no", "yes"])?;
    let after = args.u64("after")?;
    let requests = args.u64("requests")?;
    args.finish()?;
    crate::common::sample_budget::<u64>(args, requests, 1)?;
    if after == 0 || requests == 0 {
        return Err(args.reject("--after and --requests must be positive"));
    }
    // Whole connections: the first request of the window finds one that is
    // used up, as every `after`-th one after it does.
    let warm = after
        .checked_mul(10u64.div_ceil(after).max(2))
        .ok_or_else(|| args.reject("--after overflows the warmup request count"))?;
    crate::network::own(report)?;
    // Nobody reads them without TLS.
    let files = Files {
        root: "".into(),
        leaf: "".into(),
        key: "".into(),
    };

    let mut phases = Phases::start(markers);
    let script = [("close", close.clone()), ("after", after.to_string())];
    let mut bench = Bench::start(driver, wire, &files, &script, false)?;
    let agent = bench.agent(Config {
        replay: if replay == "yes" {
            Replay::StaleConnection
        } else {
            Replay::Never
        },
        ..bench.config(&files)?
    })?;
    let url = bench.url.clone();
    let content = Content::pattern(2);
    let work = async |n: u64, samples: Option<&Latencies>| {
        let mut found = Found::default();
        let mut buf = [0; 64];
        for index in 0..n {
            let begun = Instant::now();
            let mut attempts = 0;
            let mut answer = loop {
                match agent.send(get(&url)?).await {
                    Ok(answer) => break answer,
                    Err(e) if attempts < ATTEMPTS => {
                        attempts += 1;
                        found.failures += 1;
                        found.not_sent += u64::from(e.dispatch() == Some(Dispatch::NotSent));
                        found.unprocessed += u64::from(e.unprocessed());
                    }
                    Err(e) => return Err(format!("send: {e}")),
                }
            };
            answer.check(wire)?;
            found.replays += answer.response().lost_attempts().len() as u64;
            answer.finish(&content, &mut buf).await?;
            if let Some(samples) = samples {
                samples.record(index, begun.elapsed());
            }
        }
        Ok::<Found, Failure>(found)
    };
    bench.engine.run(work(warm, None))?;
    let before = bench.edge(0)?;

    let latencies = Latencies::new(requests);
    phases.open_window();
    let found = bench.engine.run(work(requests, Some(&latencies)))?;
    let window = phases.close_window();

    let end = bench.edge(0)?;
    drop(agent);
    bench.put(report);
    report.put("close", close);
    report.put("replay", replay);
    report.put("after", after);
    report.put("requests", requests);
    report.put("failures", found.failures);
    report.put("failures_not_sent", found.not_sent);
    report.put("failures_unprocessed", found.unprocessed);
    report.put("replays", found.replays);
    report.put("connections_used_up", requests.div_ceil(after));
    let each = window.as_secs_f64() * 1e6 / requests as f64;
    report.put("us_per_request", format!("{each:.3}"));
    latencies.put(report, "")?;
    let span = bench.span(before, end, report)?;
    span.put(report, &["accepted", "requests", "responses"]);
    bench.finish()?;
    phases.finish(report);
    Ok(())
}
