//! `http-fields`: one request after another, each answered with many fields
//! whose values were not in any of the 255 answers before.

use super::content::Content;
use super::heads::{HEADS, name, value};
use super::{Bench, Driver, Files, WARMUP, Wire, get};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};

/// Below the 100 fields that the client takes by default.
const MOST: u64 = 90;

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let fields = super::count(args, "fields", MOST)?;
    let len = super::count(args, "value-bytes", 512)?;
    let huffman = args.choice("huffman", &["yes", "no"])?;
    let index = args.choice("index", &["yes", "no"])?;
    let requests = args.u64("requests")?;
    args.finish()?;
    crate::network::own(report)?;
    if requests == 0 || len < 16 {
        return Err(args.reject("--requests must be positive and --value-bytes at least 16"));
    }

    let mut phases = Phases::start(markers);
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
                return Err(format!("{} fields, not {}", headers.len(), fields + 1));
            }
            if headers
                .get(name.as_str())
                .map(straumr_http::http::HeaderValue::as_bytes)
                != Some(value.as_bytes())
            {
                return Err(format!("{name} is not {value}"));
            }
            answer.finish(&content, &mut buf).await?;
        }
        Ok::<(), Failure>(())
    };
    bench.engine.run(ask(0, WARMUP))?;
    let before = bench.edge(0)?;

    phases.open_window();
    bench.engine.run(ask(WARMUP, WARMUP + requests))?;
    let window = phases.close_window();

    let after = bench.edge(0)?;
    drop(agent);
    bench.put(report);
    report.put("fields", fields);
    report.put("value_bytes", len);
    report.put("huffman", huffman);
    report.put("index", index);
    report.put("requests", requests);
    report.put("heads", &bench.peer.heads);
    let each = window.as_secs_f64() * 1e6 / requests as f64;
    report.put("us_per_request", format!("{each:.3}"));
    let span = bench.span(before, after, report)?;
    span.put(report, &["accepted", "requests"]);
    report.put("head_bytes", span.get("block_bytes") / requests);
    bench.finish()?;
    phases.finish(report);
    Ok(())
}
