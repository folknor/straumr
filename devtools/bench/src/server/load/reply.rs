//! `server-reply`: the same GET again and again on every connection.
//!
//! * `--handler ready` answers at once. `wait` awaits a [`Helper`], which wakes it
//!   `--wait-us` after it was asked. `sync` is a `Handler::limited` with `--places`.
//! * `--reply buffered` is content the handler has. `stream` is an async source of
//!   unknown length, `reader` a synchronous one with its length, and `writer` a
//!   closure without.
//! * `--layers N` pass-through layers around it, of `--layer-kind async|sync`.

use super::app::{self, Helper, Tally};
use super::serving::{self, Plan};
use super::{Common, Shape, Standing, size};
use crate::common::{Args, Report};
use std::sync::Arc;
use std::time::Duration;
use straumr_bench::figure::field;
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

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let common = Common::enter(args)?;
    let standing = Standing::parse(args)?;
    let handler = args.string("handler")?;
    let wait_us = args.u64("wait-us")?;
    let places = args.u64("places")?;
    let reply = args.string("reply")?;
    let bytes = args.u64("size")?;
    let layers = args.u64("layers")?;
    let layer_kind = args.string("layer-kind")?;
    let kind = match reply.as_str() {
        "buffered" => Kind::Buffered,
        "stream" => Kind::Stream,
        "reader" => Kind::Reader,
        "writer" => Kind::Writer,
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    };
    args.finish()?;
    super::pin::to(&common.cpus.server)?;
    let tally = Arc::new(Tally::default());
    let helper = Helper::start(Duration::from_micros(wait_us))?;
    let content = app::fill(size(bytes)?);
    let mut app = App::default();
    let (at, limit) = (Method::GET, BodyLimit(0));
    let seen = Arc::clone(&tally);
    match handler.as_str() {
        "ready" => {
            app.routes.add(
                at,
                "/",
                limit,
                straumr_server::web::Handler::future(move |_| {
                    seen.handled.add();
                    std::future::ready(kind.reply(content))
                }),
            );
        }
        "wait" => {
            let helper = helper.clone();
            app.routes.add(
                at,
                "/",
                limit,
                straumr_server::web::Handler::future(move |_| {
                    seen.handled.add();
                    let wait = helper.wait();
                    async move {
                        wait.await;
                        kind.reply(content)
                    }
                }),
            );
        }
        "sync" => {
            let parallel = app::places(places, standing.callers())?;
            app.routes.add(
                at,
                "/",
                limit,
                straumr_server::web::Handler::limited(&parallel, move |_| {
                    let _inside = seen.placed.enter();
                    seen.handled.add();
                    kind.reply(content)
                }),
            );
        }
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    }
    app::layer(&mut app, layers, layer_kind == "sync", &tally);

    let shape = Shape {
        wanted_sized: matches!(kind, Kind::Buffered | Kind::Reader),
        ..Shape::get(size(bytes)?)
    };
    let before = std::cell::Cell::new(Reading::default());
    let after = std::cell::Cell::new(Reading::default());
    #[derive(Clone, Copy, Default)]
    struct Reading {
        handled: u64,
        layered: u64,
    }
    let counts = || Reading {
        handled: tally.handled.get(),
        layered: tally.layers.get(),
    };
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
        setup,
    )?;
    let handled = after.get().handled - before.get().handled;
    let layered = after.get().layered - before.get().layered;
    if handled != standing.requests || ran.count("answered")? != handled {
        return Err(format!("{handled} calls of the handler").into());
    }
    if layered != layers * handled {
        return Err(format!("{layered} calls of {layers} layers").into());
    }
    let waits = helper.late().len();
    if waits != if handler == "wait" { handled } else { 0 } {
        return Err(format!("{waits} waits for {handled} calls").into());
    }
    if tally.placed.most() > places {
        return Err(format!("{} in {places} places", tally.placed.most()).into());
    }
    standing.put(report);
    report.describe(field::HANDLER, &handler);
    report.describe(field::REPLY, reply);
    report.measure(field::SIZE, bytes);
    report.measure(field::LAYERS, layers);
    report.describe(field::LAYER_KIND, layer_kind);
    let megabytes = (standing.requests * bytes) as f64 / 1e6;
    let rate = megabytes / ran.window.as_secs_f64();
    report.measure(field::MB_PER_S, rate);
    if handler == "wait" {
        report.measure(field::WAIT_US, wait_us);
        serving::put_late(report, &helper)?;
    }
    if handler == "sync" {
        report.measure(field::PLACES, places);
        report.measure(field::MOST_PLACED, tally.placed.most());
    }
    Ok(ran.finished)
}
