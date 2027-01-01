//! `http-compress --body FILE --coding gzip|zstd --requests N [--bytes N]
//! [--type json|png] [--reply buffered|stream|writer]`: a fixed number
//! of requests for one JSON body, compressed by the web layer or found not to be
//! worth it. There is no connection: the application is called in process and the
//! reply written to a sink on this thread, so the window is the encoder and what
//! hands it the bytes.
//!
//! `--bytes` takes so much of the file. `--type png` calls the same bytes
//! `image/png`, which no reply is compressed for. `--reply` is where they come from:
//! a buffered body, a stream of 4 KiB pieces, or a closure that writes as much at a
//! time and flushes nothing. The last two do not say how long the body is, so JSON is
//! compressed however short it is.
//!
//! Setup keeps the first reply. Every later one has to have the coding and the bytes
//! of that: a reused encoder gives the same ones. One that is not compressed has to
//! be the body. That goes for a buffered body of up to 16 KiB as well that would get no
//! shorter, which is for the web layer to find out.

use crate::common::{Args, Failure, Report};
use std::io::{self, Write};
use straumr_bench::figure::field;
use straumr_server::web::{App, Compression, Reply, Request};
use straumr_server::{BodyLimit, FinalStatus, Method};

/// What a streamed body comes in.
const PIECE: usize = 4 * 1024;

/// Compares what it is given, which has to begin with what is left here.
struct Same<'a>(&'a [u8]);
impl Write for Same<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .strip_prefix(data)
            .ok_or_else(|| io::Error::other("not the bytes of the first reply"))?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What the reply says its coding is. It has to be a 200 that varies by what the
/// client accepts.
fn coding_of(reply: &Reply) -> Result<&str, Failure> {
    let response = reply.response();
    if response.status() != 200 {
        return Err(format!("a reply with status {:?}", response.status()).into());
    }
    if response.header_value("vary") != Some(b"Accept-Encoding") {
        return Err("a reply does not vary by accept-encoding".to_owned().into());
    }
    match response.header_value("content-encoding") {
        None => Ok("identity"),
        Some(coding) => std::str::from_utf8(coding).map_err(|e| e.to_string().into()),
    }
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let path = args.path("body")?;
    let coding = args.string("coding")?;
    let requests = args.u64("requests")?;
    let length = args.optional("bytes")?;
    let kind = args.optional("type")?.unwrap_or_else(|| "json".into());
    let source = args.optional("reply")?.unwrap_or_else(|| "buffered".into());
    args.finish()?;

    let mut data = straumr_bench::fixture::Fixture::Roads.read(&path)?;
    if let Some(text) = length {
        let length = text
            .parse()
            .map_err(|e| args.reject(format!("--bytes {text:?}: {e}")))?;
        if !(1..=data.len()).contains(&length) {
            return Err(args.reject(format!("--bytes {length}: the file has {}", data.len())));
        }
        data.truncate(length);
    }
    // Replies borrow it, so that no copy of it is in the window.
    let body: &'static [u8] = Vec::leak(data);
    let media_type = if kind == "png" {
        "image/png"
    } else {
        "application/json"
    };
    let options = Compression::default();
    let known = source == "buffered";
    report.measure(field::KNOB_MIN_LENGTH, options.min_length);
    let mut expected = if kind == "png" || (known && (body.len() as u64) < options.min_length) {
        "identity"
    } else {
        &coding
    };
    // It is encoded ahead of its head, and sent as it is if that does not pay.
    let may_stay = known && body.len() <= straumr_server::BLOCK;
    let mut app = App::default();
    app.compress(options);
    enum Source {
        Buffered,
        Stream,
        Writer,
    }
    let from = match source.as_str() {
        "stream" => Source::Stream,
        "writer" => Source::Writer,
        "buffered" => Source::Buffered,
        _ => return Err(args.reject("unknown reply source")),
    };
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            let head =
                straumr_server::Head::new(FinalStatus::OK).header("content-type", media_type);
            match from {
                Source::Stream => {
                    let pieces = body.chunks(PIECE).map(io::Result::Ok);
                    Reply::chunks(head, None, futures_lite::stream::iter(pieces))
                }
                Source::Writer => Reply::writer(head, None, |out| {
                    body.chunks(PIECE)
                        .try_for_each(|piece| out.write_all(piece))
                }),
                Source::Buffered => head.body(body).into(),
            }
        }),
    );
    let ask = |expected: Option<&str>| -> Result<Reply, Failure> {
        let request = Request::build(Method::GET, "/")
            .header("host", "localhost")
            .header("accept-encoding", &coding)
            .body("")
            .map_err(|e| format!("building a request: {e}"))?;
        let reply = app.call_blocking(request);
        let got = coding_of(&reply)?;
        if let Some(expected) = expected
            && got != expected
        {
            return Err(format!("a reply is {got}, not {expected}").into());
        }
        Ok(reply)
    };
    let mut first = Vec::new();
    let reply = ask((!may_stay).then_some(expected))?;
    let observed = coding_of(&reply)?.to_owned();
    if may_stay && observed == "identity" {
        expected = "identity";
    }
    if observed != expected {
        return Err(format!("a reply is {observed}, not {expected}").into());
    }
    reply
        .write_to(&mut first)
        .map_err(|e| format!("a reply: {e}"))?;
    if expected == "identity" && first != body {
        return Err("a reply that is not compressed is not the body"
            .to_owned()
            .into());
    }

    let measuring = setup.open();
    for _ in 0..requests {
        let mut sink = Same(&first);
        ask(Some(expected))?
            .write_to(&mut sink)
            .map_err(|e| format!("a reply: {e}"))?;
        if !sink.0.is_empty() {
            return Err(format!("a reply is {} bytes short", sink.0.len()).into());
        }
    }
    let measured = measuring.close();
    let window = measured.duration();
    let finished = measured.finish(report);
    report.describe(field::CODING, &coding);
    report.describe(field::OBSERVED_CODING, observed);
    report.describe(field::TYPE, kind);
    report.describe(field::REPLY, source);
    report.measure(field::ASKED_REQUESTS, requests);
    report.measure(field::BODY_BYTES, body.len());
    report.measure(field::REPLY_BYTES, first.len());
    let megabytes = body.len() as f64 * requests as f64 / 1e6;
    report.measure(field::MB_PER_S, megabytes / window.as_secs_f64());
    report.measure(
        field::US_PER_REQUEST,
        window.as_secs_f64() * 1e6 / requests as f64,
    );
    Ok(finished)
}
