//! `server-reply`: the same GET again and again on every connection.
//!
//! * `--handler ready` answers at once. `wait` awaits a [`Helper`], which wakes it
//!   `--wait-us` after it was asked. `sync` is a `sync_route` with `--places`.
//! * `--reply buffered` is content the handler has. `stream` is an async source of
//!   unknown length, `reader` a synchronous one with its length, and `writer` a
//!   closure without.
//! * `--layers N` pass-through layers around it, of `--layer-kind async|sync`.

use super::app::{self, Helper, Tally};
use super::serving::{self, Plan};
use super::{Common, MAX_SIZE, MAX_WORKERS, Shape, Standing, size};
use crate::common::{Args, Markers, Outcome, Report};
use std::sync::Arc;
use std::time::Duration;
use straumr_server::web::{App, Reply};
use straumr_server::{BodyLimit, FinalStatus, Method};

/// Bytes a closure writes at a time.
const PIECE: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Buffered,
    Stream,
    Reader,
    Writer,
}

impl Kind {
    fn reply(self, content: &'static [u8]) -> Reply {
        let ok = straumr_server::Head::new(FinalStatus::OK);
        match self {
            Self::Buffered => ok.body(content).into(),
            Self::Stream => Reply::stream(ok, None, content),
            Self::Reader => Reply::reader(ok, Some(content.len() as u64), content),
            Self::Writer => Reply::writer(ok, None, move |out| {
                content
                    .chunks(PIECE)
                    .try_for_each(|piece| out.write_all(piece))
            }),
        }
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let common = Common::enter(args)?;
    let standing = Standing::parse(args)?;
    let handler = args.choice("handler", &["ready", "wait", "sync"])?;
    let wait_us = args.bounded("wait-us", 1, 10_000_000)?;
    let places = args.bounded("places", 1, MAX_WORKERS)?;
    let reply = args.choice("reply", &["buffered", "stream", "reader", "writer"])?;
    let bytes = args.bounded("size", 1, MAX_SIZE)?;
    let layers = args.bounded("layers", 0, 256)?;
    let layer_kind = args.choice("layer-kind", &["async", "sync"])?;
    let kind = match reply.as_str() {
        "buffered" => Kind::Buffered,
        "stream" => Kind::Stream,
        "reader" => Kind::Reader,
        _ => Kind::Writer,
    };
    let sync_body = matches!(kind, Kind::Reader | Kind::Writer);
    let sync_layers = layers > 0 && layer_kind == "sync";
    if (sync_body || sync_layers) && standing.callers() > MAX_WORKERS {
        return Err(args.reject(format!(
            "each of {} requests at once needs a worker for its {}, and there may be {MAX_WORKERS}",
            standing.callers(),
            if sync_body { "body" } else { "layers" }
        )));
    }

    args.finish()?;
    crate::network::own(report)?;
    super::pin::to(&common.cpus.server)?;
    let tally = Arc::new(Tally::default());
    let helper = Helper::start(Duration::from_micros(wait_us))?;
    let content = app::fill(size(bytes)?);
    let mut app = App::default();
    let (at, limit) = (Method::GET, BodyLimit(0));
    let seen = Arc::clone(&tally);
    match handler.as_str() {
        "ready" => {
            app.route(at, "/", limit, move |_| {
                seen.handled.add();
                std::future::ready(kind.reply(content))
            });
        }
        "wait" => {
            let helper = helper.clone();
            app.route(at, "/", limit, move |_| {
                seen.handled.add();
                let wait = helper.wait();
                async move {
                    wait.await;
                    kind.reply(content)
                }
            });
        }
        _ => {
            let parallel = app::places(places, standing.callers())?;
            app.sync_route(at, "/", limit, &parallel, move |_| {
                let _inside = seen.placed.enter();
                seen.handled.add();
                kind.reply(content)
            });
        }
    }
    app::layer(&mut app, layers, layer_kind == "sync", &tally);

    let shape = Shape {
        wanted_sized: matches!(kind, Kind::Buffered | Kind::Reader),
        ..Shape::get(size(bytes)?)
    };
    let before = std::cell::Cell::new((0, 0));
    let after = std::cell::Cell::new((0, 0));
    let counts = || (tally.handled.get(), tally.layers.get());
    let ran = serving::run(
        Plan {
            common: &common,
            app,
            admission: serving::admission(standing.connections + 16, 16)?,
            shape,
            work: "standing",
            args: standing.args(),
            opens: Box::new(|| {
                before.set(counts());
                helper.forget();
            }),
            held: None,
            closes: Box::new(|| after.set(counts())),
            probes: false,
            may_tell: |_| false,
        },
        report,
        markers,
    )?;
    let handled = after.get().0 - before.get().0;
    let layered = after.get().1 - before.get().1;
    if handled != standing.requests || ran.count("answered")? != handled {
        return Err(format!("{handled} calls of the handler"));
    }
    if layered != layers * handled {
        return Err(format!("{layered} calls of {layers} layers"));
    }
    let waits = helper.late().len();
    if waits != if handler == "wait" { handled } else { 0 } {
        return Err(format!("{waits} waits for {handled} calls"));
    }
    if tally.placed.most() > places {
        return Err(format!("{} in {places} places", tally.placed.most()));
    }
    standing.put(report);
    report.put("handler", &handler);
    report.put("reply", reply);
    report.put("size", bytes);
    report.put("layers", layers);
    report.put("layer_kind", layer_kind);
    let megabytes = (standing.requests * bytes) as f64 / 1e6;
    let rate = megabytes / ran.window.as_secs_f64();
    report.put("mb_per_s", format!("{rate:.1}"));
    if handler == "wait" {
        report.put("wait_us", wait_us);
        serving::put_late(report, &helper);
    }
    if handler == "sync" {
        report.put("places", places);
        report.put("most_placed", tally.placed.most());
    }
    Ok(())
}
