//! `http-send --protocol h1|h2 --headers N --body none|sized|expect
//! --requests N`: a fixed number of sequential requests, each built from
//! one prebuilt shape, over one established session to the loopback peer.
//! The window holds the requests alone: it opens once the
//! session is up and warm, and closes after the last response body has
//! been read to its end.
//!
//! Each arm does its protocol's work on every request. HTTP/2's
//! `Engine::begin` collects the request's fields into a fresh
//! `Vec<HeaderField>` (and formats `content-length` into a `String` when
//! there is a body), and HPACK encodes them. HTTP/1.1's `begin` rebuilds
//! the head through the `straumr_http_core::h1::Request` builder, one call and
//! one field push per header. `--headers` sets how many fields the shape carries beyond the
//! client's own, so each cost's growth with field count shows; `--body
//! sized` sends a 256-byte body with `content-length`, and `--body expect`
//! the same with `expect: 100-continue`, which the peer answers.
//!
//! Each request is built in the window from the shape (URL parse, a clone
//! of the prebuilt `HeaderMap`, the body bytes): a `Request` is consumed by
//! the send, so some construction per request is the API's.
//!
//! The peer is another process, so the window's CPU time and context
//! switches, which the sidecar reads over the WINDOW_START..WINDOW_END
//! phase, are the client's alone: the calling thread, the session's pump
//! thread (`Engine::begin`, encoding, decoding the response head) and the
//! async-io reactor.

use super::{ANSWER, PAYLOAD, Peer, Wire, config, finish};
use crate::common::{Args, Failure, Outcome, Report};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use straumr_bench::figure::field;
use straumr_http::{BlockingClient, Body, HeaderMap, Method, Request};

/// Requests sent in setup, once the session is up: the pool, the HPACK
/// tables and the allocator's free lists settle before the window.
const WARMUP: u64 = 1000;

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
        let mut template = Request::get(&url)
            .build()
            .map_err(|e| format!("{url}: {e}"))?;
        for i in 0..fields {
            template = template
                .into_builder()
                .header(
                    &format!("x-bench-field-{i:02}"),
                    format!("value-{i:02}-0123456789abcdef"),
                )
                .build()
                .map_err(|e| format!("header {i}: {e}"))?;
        }
        Ok(Self {
            url,
            headers: template.headers().clone(),
            body,
        })
    }

    fn build(&self) -> Result<Request, Failure> {
        let method = match self.body {
            BodyKind::None => Method::GET,
            BodyKind::Sized | BodyKind::Expect => Method::POST,
        };
        let mut request = Request::builder(method, &self.url).headers(self.headers.clone());
        if self.body != BodyKind::None {
            request = request.body(Body::bytes(&PAYLOAD[..]));
        }
        if self.body == BodyKind::Expect {
            request = request.expect_continue();
        }
        request
            .build()
            .map_err(|e| format!("{}: {e}", self.url).into())
    }
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let wire = Wire::parse(args)?;
    let fields = args.u64("headers")?;
    let body = match args.choice("body", super::SEND_BODIES)?.as_str() {
        "sized" => BodyKind::Sized,
        "expect" => BodyKind::Expect,
        "none" => BodyKind::None,
        _ => return Err(args.reject("unknown send body")),
    };
    let requests = args.u64("requests")?;
    args.finish()?;

    let peer = Peer::start(wire, "--send", body.name())?;
    let shape = Shape::new(peer.url("/"), fields, body)?;
    let dialed = Arc::new(AtomicU64::new(0));
    let client =
        BlockingClient::try_new(config(wire, &dialed)).map_err(|e| format!("client: {e}"))?;
    let mut sink = [0; 64];
    for _ in 0..WARMUP {
        exchange(&client, &shape, wire, &mut sink)?;
    }
    let dialed_setup = dialed.load(Relaxed);

    let measuring = setup.open();
    for _ in 0..requests {
        exchange(&client, &shape, wire, &mut sink)?;
    }
    let measured = measuring.close();
    let window = measured.duration();
    let dialed_window = dialed.load(Relaxed) - dialed_setup;

    drop(client);
    peer.finish()?;
    let finished = measured.finish(report);
    report.describe(field::ASKED_PROTOCOL, wire.name());
    report.measure(field::HEADERS, fields);
    report.describe(field::BODY, body.name());
    let body_bytes = if body == BodyKind::None {
        0
    } else {
        PAYLOAD.len()
    };
    report.measure(field::BODY_BYTES, body_bytes);
    report.measure(field::RESPONSE_BYTES, ANSWER.len());
    report.measure(field::ASKED_REQUESTS, requests);
    report.measure(field::WARMUP_REQUESTS, WARMUP);
    report.measure(field::CONNECTIONS_DIALED, dialed_setup + dialed_window);
    report.measure(field::WINDOW_DIALS, dialed_window);
    report.measure(
        field::US_PER_REQUEST,
        window.as_secs_f64() * 1e6 / requests as f64,
    );
    Ok(finished)
}

/// One request built from `shape`, sent, and its response read to the end.
fn exchange(client: &BlockingClient, shape: &Shape, wire: Wire, sink: &mut [u8]) -> Outcome {
    let request = shape.build()?;
    let mut response = client.send(request).map_err(|e| format!("send: {e}"))?;
    finish(&mut response, wire, sink)
}
