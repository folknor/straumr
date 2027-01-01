//! `http-fields`: one request after another, each answered with many fields
//! whose values were not in any of the 255 answers before.

use super::content::Content;
use super::heads::{HEADS, name, value};
use super::{Bench, Driver, Files, WARMUP, Wire, get};
use crate::common::{Args, Failure, Report};
use straumr_bench::figure::field;

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let fields = super::count(args, "fields")?;
    let len = super::count(args, "value-bytes")?;
    let huffman = args.string("huffman")?;
    let index = args.string("index")?;
    let requests = args.u64("requests")?;
    args.finish()?;

    let script = [
        ("fields", fields.to_string()),
        ("value", len.to_string()),
        ("huffman", huffman.clone()),
        ("index", index.clone()),
    ];
    let mut bench = Bench::start(driver, wire, &files, &script, false)?;
    let agent = bench.agent(bench.config(&files)?)?;
    // One field of each head that the peer has, in turn, made before the window.
    let expected: Vec<(String, String)> = (0..HEADS)
        .zip((0..fields).cycle())
        .map(|(head, field)| (name(field), value(head, field, len)))
        .collect();
    let content = Content::pattern(2);
    let url = bench.url.clone();
    let ask = async |from: u64, to: u64| {
        let mut buf = [0; 64];
        for (_, (name, value)) in (from..to).zip(
            expected
                .iter()
                .cycle()
                .skip(usize::try_from(from).unwrap_or(0)),
        ) {
            let answer = agent.send(get(&url)?).await;
            let mut answer = answer.map_err(|e| format!("send: {e}"))?;
            answer.check(wire)?;
            let headers = &answer.response().headers;
            // The content-length is one more.
            if headers.len() != fields + 1 {
                return Err(format!("{} fields, not {}", headers.len(), fields + 1).into());
            }
            if headers
                .get(name.as_str())
                .map(straumr_http::http::HeaderValue::as_bytes)
                != Some(value.as_bytes())
            {
                return Err(format!("{name} is not {value}").into());
            }
            answer.finish(&content, &mut buf).await?;
        }
        Ok::<(), Failure>(())
    };
    bench.engine.run(ask(0, WARMUP))?;
    let before = bench.edge(0)?;

    let measuring = setup.open();
    bench.engine.run(ask(WARMUP, WARMUP + requests))?;
    let measured = measuring.close();
    let window = measured.duration();

    let after = bench.edge(0)?;
    drop(agent);
    bench.put(report);
    report.measure(field::FIELDS, fields);
    report.measure(field::VALUE_BYTES, len);
    report.describe(field::HUFFMAN, huffman);
    report.describe(field::INDEX, index);
    report.measure(field::ASKED_REQUESTS, requests);
    report.describe(field::HEADS, &bench.peer.heads);
    let each = window.as_secs_f64() * 1e6 / requests as f64;
    report.measure(field::US_PER_REQUEST, each);
    let span = bench.span(&before, after, report)?;
    super::stats::put!(span, report, accepted, requests);
    report.measure(field::HEAD_BYTES, span.delta.block_bytes / requests);
    bench.finish()?;
    let finished = measured.finish(report);
    Ok(finished)
}
