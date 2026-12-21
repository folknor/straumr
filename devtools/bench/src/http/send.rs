//! `http-send --protocol h1|h2 --headers N --body none|sized|expect
//! --requests N`: a fixed number of sequential requests, each built from
//! one prebuilt shape, over one established session to the loopback peer
//! (PERF-006). The window holds the requests alone: it opens once the
//! session is up and warm, and closes after the last response body has
//! been read to its end.
//!
//! The finding's two costs are on every request of the matching arm:
//! HTTP/2's `Engine::begin` collects the request's fields into a fresh
//! `Vec<HeaderField>` (and formats `content-length` into a `String` when
//! there is a body), and HTTP/1.1's `begin` rebuilds the head through the
//! `straumr_http_core::Request` builder, one call and one field push per
//! header. `--headers` sets how many fields the shape carries beyond the
//! client's own, so each cost's growth with field count shows; `--body
//! sized` sends a 256-byte body with `content-length`, and `--body expect`
//! the same with `expect: 100-continue`, which the peer answers.
//!
//! Each request is built in the window from the shape (URL parse, a clone
//! of the prebuilt `HeaderMap`, the body bytes): a `Request` is consumed by
//! the send, so some construction per request is the API's. Its cost is
//! measured on its own in setup, so the evidence can take it out.
//!
//! In the evidence build the counting allocator's totals over the window
//! are reported, with the construction's own per request. The peer is
//! another process, so every allocation counted is the client's: the
//! calling thread (construction, admission, pool checkout, the response
//! and its body), the session's pump thread (`Engine::begin`, encoding,
//! decoding the response head into a `HeaderMap`, timers) and the async-io
//! reactor. The pump runs `Engine::begin` on its own thread, which the
//! public API cannot bracket; sequential requests over one session are
//! what make the window's totals divide into requests. The pump's last
//! steps after a response's end can run past the caller's read of it, so a
//! few allocations at each edge of the window may land on either side of
//! it; over a run's requests that is noise.

use super::{ANSWER, Peer, Wire, choice_or, config, finish};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use straumr_http::{BlockingClient, Body, HeaderMap, Method, Request};

/// The default request count. On a modern x86 host a loopback request
/// round trip through the blocking client takes tens of microseconds, so
/// this is a window of roughly a minute; `--requests` scales it.
const DEFAULT_REQUESTS: u64 = 1_000_000;

/// Requests sent in setup, once the session is up: the pool, the HPACK
/// tables and the allocator's free lists settle before the window.
const WARMUP: u64 = 1000;

/// The most fields `--headers` takes.
const MAX_HEADERS: u64 = 64;

/// The sized body.
const PAYLOAD: [u8; 256] = [b'x'; 256];

/// Requests built to measure construction alone.
#[cfg(straumr_bench_counters)]
const BUILD_SAMPLES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    None,
    Sized,
    Expect,
}

impl BodyKind {
    fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sized => "sized",
            Self::Expect => "expect",
        }
    }
}

/// What every request is built from.
struct Shape {
    url: String,
    headers: HeaderMap,
    body: BodyKind,
}

impl Shape {
    fn new(url: String, fields: u64, body: BodyKind) -> Result<Self, Failure> {
        let mut template = Request::get(&url).map_err(|e| format!("{url}: {e}"))?;
        for i in 0..fields {
            template = template
                .header(&format!("x-bench-field-{i:02}"), format!("value-{i:02}-0123456789abcdef"))
                .map_err(|e| format!("header {i}: {e}"))?;
        }
        Ok(Self {
            url,
            headers: template.headers,
            body,
        })
    }

    fn build(&self) -> Result<Request, Failure> {
        let method = match self.body {
            BodyKind::None => Method::GET,
            BodyKind::Sized | BodyKind::Expect => Method::POST,
        };
        let mut request = Request::new(method, &self.url).map_err(|e| format!("{}: {e}", self.url))?;
        request.headers = self.headers.clone();
        if self.body != BodyKind::None {
            request.body = Body::bytes(&PAYLOAD[..]);
        }
        request.expect_continue = self.body == BodyKind::Expect;
        Ok(request)
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let wire = Wire::parse(args)?;
    let fields = args.u64_or("headers", 8)?;
    if fields > MAX_HEADERS {
        return Err(format!("--headers {fields}: at most {MAX_HEADERS}"));
    }
    let body = match choice_or(args, "body", &["none", "sized", "expect"], "none")?.as_str() {
        "sized" => BodyKind::Sized,
        "expect" => BodyKind::Expect,
        _ => BodyKind::None,
    };
    let requests = args.u64_or("requests", DEFAULT_REQUESTS)?;
    if requests == 0 {
        return Err("--requests must be positive".to_owned());
    }

    let mut phases = Phases::start(markers);
    let peer = Peer::start(wire, body == BodyKind::Expect)?;
    let shape = Shape::new(peer.url("/"), fields, body)?;
    // Before the client exists, so this thread is the only one allocating.
    #[cfg(straumr_bench_counters)]
    let built = build_cost(&shape)?;
    let dialed = Arc::new(AtomicU64::new(0));
    let client = BlockingClient::try_new(config(wire, &dialed)).map_err(|e| format!("client: {e}"))?;
    let mut sink = [0; 64];
    for _ in 0..WARMUP {
        exchange(&client, &shape, wire, &mut sink)?;
    }
    let dialed_setup = dialed.load(Relaxed);

    #[cfg(straumr_bench_counters)]
    let before = crate::common::alloc::snapshot();
    phases.open_window();
    for _ in 0..requests {
        exchange(&client, &shape, wire, &mut sink)?;
    }
    let window = phases.close_window();
    #[cfg(straumr_bench_counters)]
    let after = crate::common::alloc::snapshot();
    let dialed_window = dialed.load(Relaxed) - dialed_setup;

    drop(client);
    drop(peer);
    phases.finish(report);
    report.put("protocol", wire.name());
    report.put("headers", fields);
    report.put("body", body.name());
    let body_bytes = if body == BodyKind::None { 0 } else { PAYLOAD.len() };
    report.put("body_bytes", body_bytes);
    report.put("response_bytes", ANSWER.len());
    report.put("requests", requests);
    report.put("warmup_requests", WARMUP);
    report.put("connections_dialed", dialed_setup + dialed_window);
    report.put("window_dials", dialed_window);
    report.put("us_per_request", format!("{:.3}", window.as_secs_f64() * 1e6 / requests as f64));
    #[cfg(straumr_bench_counters)]
    put_allocations(report, requests, built, before, after);
    Ok(())
}

/// One request built from `shape`, sent, and its response read to the end.
fn exchange(client: &BlockingClient, shape: &Shape, wire: Wire, sink: &mut [u8]) -> Outcome {
    let request = shape.build()?;
    let mut response = client.send(request).map_err(|e| format!("send: {e}"))?;
    finish(&mut response, wire, sink)
}

/// Allocation calls, reallocations and bytes one request's construction
/// costs, as fractions (they divide evenly, being the same every time).
#[cfg(straumr_bench_counters)]
fn build_cost(shape: &Shape) -> Result<[f64; 3], Failure> {
    let mut built = Vec::with_capacity(BUILD_SAMPLES);
    let before = crate::common::alloc::snapshot();
    for _ in 0..BUILD_SAMPLES {
        built.push(shape.build()?);
    }
    let after = crate::common::alloc::snapshot();
    drop(built);
    let samples = BUILD_SAMPLES as f64;
    Ok([
        (after.0 - before.0) as f64 / samples,
        (after.1 - before.1) as f64 / samples,
        (after.2 - before.2) as f64 / samples,
    ])
}

/// The window's allocation totals, per request, and per request less
/// construction: what the client itself allocates to send a request and
/// take its response. Absent from the clean build, never zero there.
#[cfg(straumr_bench_counters)]
fn put_allocations(
    report: &mut Report,
    requests: u64,
    built: [f64; 3],
    before: (u64, u64, u64),
    after: (u64, u64, u64),
) {
    let totals = [after.0 - before.0, after.1 - before.1, after.2 - before.2];
    let names = ["alloc_calls", "alloc_reallocs", "alloc_bytes"];
    let n = requests as f64;
    for ((name, total), build) in names.iter().zip(totals).zip(built) {
        let per = total as f64 / n;
        report.put(name, total);
        report.put(&format!("{name}_per_request"), format!("{per:.3}"));
        report.put(&format!("build_{name}_per_request"), format!("{build:.3}"));
        report.put(&format!("send_{name}_per_request"), format!("{:.3}", per - build));
    }
}
