//! `http-compress --body FILE --coding gzip|zstd --requests N`: a fixed number
//! of requests for one JSON body, compressed by the web layer. There is no
//! connection: the application is called in process and the reply written to a
//! sink on this thread, so the window is the encoder and what hands it the bytes.
//!
//! Setup checks that the reply has the coding asked for, and reports its size.
//! Every later one has to be as long, and a reused encoder gives the same bytes.

use crate::common::{Args, Markers, Outcome, Phases, Report, read_fixture};
use std::io::{self, Write};
use straumr_server::web::{App, Compression, Request};
use straumr_server::{BodyLimit, FinalStatus, Method, Response};

const DEFAULT_REQUESTS: u64 = 2_000;

/// Counts what it is given.
struct Sink(u64);
impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 += data.len() as u64;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let path = args.path("body")?;
    let coding = args.choice("coding", &["gzip", "zstd"])?;
    let requests = args.u64_or("requests", DEFAULT_REQUESTS)?;
    if requests == 0 {
        return Err("--requests must be positive".to_owned());
    }

    let mut phases = Phases::start(markers);
    // Replies borrow it, so that no copy of it is in the window.
    let body: &'static [u8] = Vec::leak(read_fixture(&path)?);
    let accepted = coding.clone();
    let mut app = App::default();
    app.compress(Compression::default());
    app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| {
        Response::new(FinalStatus::OK)
            .header("content-type", "application/json")
            .body(body)
    });
    let ask = || {
        Request::build(Method::GET, "/")
            .header("host", "localhost")
            .header("accept-encoding", &accepted)
            .body("")
            .map(|request| app.call_blocking(request))
            .map_err(|e| format!("building a request: {e}"))
    };
    let mut first = Vec::new();
    let reply = ask()?;
    if reply.response().header_value("content-encoding") != Some(coding.as_bytes()) {
        return Err(format!("the reply is not {coding}"));
    }
    reply
        .write_to(&mut first)
        .map_err(|e| format!("a reply: {e}"))?;

    phases.open_window();
    for _ in 0..requests {
        let mut sink = Sink(0);
        ask()?
            .write_to(&mut sink)
            .map_err(|e| format!("a reply: {e}"))?;
        if sink.0 != first.len() as u64 {
            return Err(format!("a reply of {} bytes, not {}", sink.0, first.len()));
        }
    }
    let window = phases.close_window();
    phases.finish(report);
    report.put("coding", coding);
    report.put("requests", requests);
    report.put("body_bytes", body.len());
    report.put("compressed_bytes", first.len());
    let megabytes = body.len() as f64 * requests as f64 / 1e6;
    report.put(
        "mb_per_s",
        format!("{:.1}", megabytes / window.as_secs_f64()),
    );
    Ok(())
}
