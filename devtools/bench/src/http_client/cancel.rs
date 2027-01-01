//! Early drops and wire resets share a cancellation comparison. The plan binds additional evidence and driver restrictions to each ending.
//!
//! `http-cancel`: exchanges that end before their answer does.
//!
//! * `head`: the caller lets go of the answer once it has the head. The peer
//!   never ends such a body, so there is always something to give up.
//! * `early` (Tokio): the caller drops the request before there is an answer.
//!   This goes in rounds: once the peer has read the requests of all callers it
//!   says so, and they are dropped together. The next round begins when the last
//!   of them is gone. A request that fails before that ends the run, since its
//!   round may never be complete.
//! * `reset`: the peer resets the stream behind the body.
//! * `fault`: the peer sends more than its content-length. The client resets
//!   the stream for that and charges its reset budget.
//!
//! After each of them the caller makes `--complete` whole exchanges. And after
//! the client has reset a stream the peer sends `--late` more `DATA` frames on
//! it, as if they had been on their way, once `--lag` further streams were
//! reset on the connection.

use straumr_bench::wire::Version;

use super::content::Content;

use super::stats::Latencies;
use super::{Agent, Bench, Driver, Files, Gate, WARMUP, Wire, count, get};
use crate::common::{Args, Failure, Outcome, Report};
use std::pin::pin;
use std::sync::Arc;
use std::time::Instant;
use straumr_bench::figure::field;
use straumr_http::{Error, ErrorKind, Method, Request};
use straumr_http_core::h2::ErrorCode;
use tokio::sync::watch;

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Head,
    Early,
    Reset,
    Fault,
}

const ENDS: &[(&str, End, &str)] = &[
    ("head", End::Head, "open"),
    ("early", End::Early, "never"),
    ("reset", End::Reset, "reset"),
    ("fault", End::Fault, "fault"),
];

#[derive(Clone)]
struct Caller {
    agent: Agent,
    wire: Wire,
    url: String,
    content: Content,
    end: End,
    complete: u64,
    gathered: watch::Receiver<u64>,
}

#[derive(Default)]
struct Found {
    ended: u64,
    completed: u64,
    /// Exchanges that ended in another way than they were meant to.
    lost: u64,
}

impl Caller {
    /// A whole exchange, on the kind of request that the peer always answers.
    async fn complete(&self, buf: &mut [u8]) -> Outcome {
        let request = Request::builder(Method::POST, &self.url)
            .build()
            .map_err(|e| {
                format!(
                    "building the completion request: {}",
                    straumr_proxy::WithCauses(&e)
                )
            })?;
        let mut answer = self.agent.send(request).await.map_err(|e| {
            format!(
                "sending the completion request: {}",
                straumr_proxy::WithCauses(&e)
            )
        })?;
        answer.check(self.wire)?;
        answer.finish(&self.content, buf).await?;
        Ok(())
    }

    /// Whether it ended as `end` says. Round `round` is that of `early`.
    async fn end(&mut self, buf: &mut [u8], round: u64) -> Result<bool, Failure> {
        let request = get(&self.url)?;
        if self.end == End::Early {
            let mut send = pin!(self.agent.send(request));
            let mut gathered = pin!(self.gathered.wait_for(|n| *n >= round));
            return std::future::poll_fn(|cx| {
                if send.as_mut().poll(cx).is_ready() {
                    // Nothing answers it, so it failed. If the peer has not read it, the
                    // other callers wait for a round that never fills up.
                    crate::common::Class::Workload
                        .error("--end early: a request failed before the caller dropped it")
                        .terminate(false);
                }
                gathered
                    .as_mut()
                    .poll(cx)
                    .map(|round| round.map(|_| true).map_err(|e| e.to_string().into()))
            })
            .await;
        }
        let Ok(mut answer) = self.agent.send(request).await else {
            return Ok(false);
        };
        answer.check(self.wire)?;
        if self.end == End::Head {
            return Ok(true);
        }
        let mut at = 0;
        let error = loop {
            match answer.read(buf).await {
                Ok(0) => return Err("an answer that was cut short ended well".to_owned().into()),
                Ok(n) => at += n as u64,
                Err(e) => break e,
            }
        };
        let error = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
        let kind = error.map(Error::kind);
        Ok(match self.end {
            End::Reset => {
                at == self.content.len()
                    && kind == Some(ErrorKind::Reset(ErrorCode::INTERNAL_ERROR))
            }
            _ => kind == Some(ErrorKind::Protocol),
        })
    }

    async fn work(
        mut self,
        latencies: Arc<Latencies>,
        gate: Arc<Gate>,
        start: Arc<Gate>,
        mut buf: Vec<u8>,
    ) -> Result<Found, Failure> {
        let mut found = Found::default();
        let mut round = 0;
        start.pass().await;
        gate.pass().await;
        while let Some(index) = latencies.claim() {
            round += 1;
            let begun = Instant::now();
            if self.end(&mut buf, round).await? {
                found.ended += 1;
            } else {
                found.lost += 1;
            }
            latencies.record(index, begun.elapsed());
            for _ in 0..self.complete {
                match self.complete(&mut buf).await {
                    Ok(()) => found.completed += 1,
                    Err(_) => found.lost += 1,
                }
            }
            if self.end == End::Early {
                gate.pass().await;
            }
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
    let names: Vec<&str> = ENDS.iter().map(|(name, ..)| *name).collect();
    let name = args.choice("end", &names)?;
    let (_, end, ends) = *ENDS
        .iter()
        .find(|(n, ..)| *n == name)
        .ok_or("a way to end")?;
    let callers = count(args, "callers")?;
    let requests = args.u64("requests")?;
    let complete = args.u64("complete")?;
    let size = args.u64("size")?;
    let late = args.u64("late")?;
    let lag = args.u64("lag")?;
    args.finish()?;
    straumr_bench::stats::sample_budget::<u64>(args, requests, 1)?;

    let mut script = vec![
        ("body", size.to_string()),
        ("ends", ends.to_owned()),
        ("late", late.to_string()),
        ("lag", lag.to_string()),
    ];
    if end == End::Early {
        script.push(("gather", callers.to_string()));
        script.push(("rounds", u64::MAX.to_string()));
    }
    let mut bench = Bench::start(driver, wire, &files, &script, false)?;
    let config = bench.config(&files)?;
    let caller = Caller {
        agent: bench.agent(config)?,
        wire,
        url: bench.url.clone(),
        content: Content::pattern(size),
        end,
        complete,
        gathered: bench.peer.gathered.clone(),
    };
    bench.engine.run(async {
        let mut buf = vec![0; 16 * 1024];
        for _ in 0..WARMUP {
            caller.complete(&mut buf).await?;
        }
        Ok::<(), Failure>(())
    })?;
    let latencies = Latencies::new(requests);
    // The opening of the window is one of its passes. In rounds the callers
    // alone meet again.
    let start = Gate::new(driver, callers + 1);
    let rounds = Gate::new(driver, callers);
    let crew = bench.engine.crew(callers, |_| {
        caller.clone().work(
            Arc::clone(&latencies),
            Arc::clone(&rounds),
            Arc::clone(&start),
            vec![0; 16 * 1024],
        )
    })?;
    let before = bench.edge(0)?;

    let measuring = setup.open();
    bench.engine.run(start.pass());
    let found = bench.engine.join(crew)?;
    let measured = measuring.close();
    let window = measured.duration();

    let (mut ended, mut completed, mut lost) = (0, 0, 0);
    for found in found {
        let found = found?;
        ended += found.ended;
        completed += found.completed;
        lost += found.lost;
    }
    // With a connection lost its resets are too, and cannot be waited for.
    let whole =
        wire.version == Version::H2 && lost == 0 && bench.dials.tally().dials == before.tally.dials;
    let resets = if whole && end != End::Reset { ended } else { 0 };
    let after = bench.edge(resets)?;
    bench.engine.run(async {
        // The client still works.
        caller.complete(&mut vec![0; 16 * 1024]).await
    })?;
    // The last round can cost the connection too, which only that exchange notices.
    if end == End::Early && bench.dials.tally().dials != before.tally.dials {
        return Err("--end early: the client lost its connection"
            .to_owned()
            .into());
    }
    drop(caller);
    bench.put(report);
    report.describe(field::END, name);
    report.measure(field::CALLERS, callers);
    report.measure(field::COMPLETE, complete);
    report.measure(field::LATE, late);
    report.measure(field::LAG, lag);
    report.measure(field::SIZE, size);
    report.measure(field::OBSERVED_REQUESTS, latencies.len());
    report.measure(field::ENDED, ended);
    report.measure(field::COMPLETED, completed);
    report.measure(field::EXCHANGES_LOST, lost);
    let each = window.as_secs_f64() * 1e6 / requests as f64;
    report.measure(field::US_PER_REQUEST, each);
    latencies.put(report, "")?;
    let span = bench.span(&before, after, report)?;
    super::stats::put!(
        span,
        report,
        accepted,
        closed,
        requests,
        sent,
        resets,
        goaways,
        goaways_error,
        late_sent,
        late_old,
        late_lost,
        updates_connection,
    );
    report.measure(field::PEER_LATE_PENDING, span.to.counts.late_pending);
    bench.finish()?;
    let finished = measured.finish(report);
    Ok(finished)
}
