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

use straumr_bench::wire::Transport;

use straumr_bench::wire::Version;

use super::content::Content;
use super::stats::Latencies;
use super::{Bench, Driver, Files, Wire, get};
use crate::common::{Args, Failure, Report};
use std::time::Instant;
use straumr_bench::figure::field;
use straumr_dial::Dispatch;
use straumr_http::{Config, Replay};

/// Attempts at one request before the run has failed.
const ATTEMPTS: u32 = 16;

#[derive(Default)]
struct Found {
    failures: u64,
    not_sent: u64,
    unprocessed: u64,
    replays: u64,
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let driver = Driver::parse(args)?;
    let wire = Wire {
        version: Version::parse(args)?,
        transport: Transport::Clear,
    };
    let close = args.choice("close", super::peer::Closes::CHOICES)?;
    let replay = args.string("replay")?;
    let after = args.u64("after")?;
    let requests = args.u64("requests")?;
    args.finish()?;
    straumr_bench::stats::sample_budget::<u64>(args, requests, 1)?;
    // Whole connections: the first request of the window finds one that is
    // used up, as every `after`-th one after it does.
    let warm = after
        .checked_mul(10u64.div_ceil(after).max(2))
        .ok_or_else(|| args.reject("--after overflows the warmup request count"))?;
    // Nobody reads them without TLS.
    let files = Files {
        root: "".into(),
        leaf: "".into(),
        key: "".into(),
    };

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
                    Err(e) => return Err(format!("send: {e}").into()),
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
    let measuring = setup.open();
    let found = bench.engine.run(work(requests, Some(&latencies)))?;
    let measured = measuring.close();
    let window = measured.duration();

    let end = bench.edge(0)?;
    drop(agent);
    bench.put(report);
    report.describe(field::CLOSE, close);
    report.describe(field::REPLAY, replay);
    report.measure(field::AFTER, after);
    report.measure(field::ASKED_REQUESTS, requests);
    report.measure(field::FAILURES, found.failures);
    report.measure(field::FAILURES_NOT_SENT, found.not_sent);
    report.measure(field::FAILURES_UNPROCESSED, found.unprocessed);
    report.measure(field::REPLAYS, found.replays);
    report.measure(field::CONNECTIONS_USED_UP, requests.div_ceil(after));
    let each = window.as_secs_f64() * 1e6 / requests as f64;
    report.measure(field::US_PER_REQUEST, each);
    latencies.put(report, "")?;
    let span = bench.span(&before, end, report)?;
    super::stats::put!(span, report, accepted, requests, responses);
    bench.finish()?;
    let finished = measured.finish(report);
    Ok(finished)
}
