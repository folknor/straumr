//! `server-upload`: the same POST again and again on every connection, answered
//! with the number of bytes that the application got.
//!
//! * `--route read`: an async handler reads the body as it comes.
//! * `read-sync`: a `Handler::limited` does, in one of `--places`.
//! * `collected`: a `Handler::collected_bytes` is given all of it, in one of `--places`.
//! * `multipart`: an async handler reads it as a form with one file.
//!
//! The synchronous two can keep their place for another `--hold-us`. The queue has
//! room for every request there can be, so nobody is ever refused.

use super::app::{self, Tally};
use super::serving::{self, Plan};
use super::{Common, MAX_SIZE, Shape, Standing, size};
use crate::common::{Args, Report};
use futures_lite::AsyncReadExt as _;
use std::io::{self, Read as _};
use std::sync::Arc;
use std::time::Duration;
use straumr_bench::figure::field;
use straumr_server::web::multipart::Limits;
use straumr_server::web::{App, Request};
use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, Response};

/// What handlers read at a time.
const BUF: usize = 16 * 1024;

/// The answer to an upload.
pub fn count(n: usize) -> Response {
    Response::text(FinalStatus::OK, &n.to_string())
}

pub async fn read(mut req: Request) -> io::Result<Response> {
    let mut buf = vec![0; BUF];
    let mut total = 0;
    loop {
        match req.reader().read(&mut buf).await? {
            0 => return Ok(count(total)),
            n => total += n,
        }
    }
}

pub fn read_sync(req: Request) -> io::Result<Response> {
    let mut body = req.body().blocking();
    let mut buf = vec![0; BUF];
    let mut total = 0;
    loop {
        match body.read(&mut buf)? {
            0 => return Ok(count(total)),
            n => total += n,
        }
    }
}

async fn form(mut req: Request) -> Result<Response, BodyError> {
    let limits = Limits {
        part: BodyLimit(MAX_SIZE),
        total: BodyLimit(2 * MAX_SIZE),
        ..Limits::default()
    };
    let mut form = req.multipart(limits)?;
    let mut total = 0;
    while let Some(mut part) = form.next().await? {
        while let Some(data) = part.data().await? {
            total += data.len();
        }
    }
    Ok(count(total))
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let common = Common::enter(args)?;
    let standing = Standing::parse(args)?;
    let route = args.string("route")?;
    let framing = args.string("framing")?;
    let bytes = args.u64("size")?;
    let places = args.u64("places")?;
    let hold_us = args.u64("hold-us")?;
    let placed = matches!(route.as_str(), "read-sync" | "collected");
    args.finish()?;
    super::pin::to(&common.cpus.server)?;
    let tally = Arc::new(Tally::default());
    let hold = move || {
        if hold_us > 0 {
            std::thread::sleep(Duration::from_micros(hold_us));
        }
    };
    let parallel = app::places(places, standing.callers())?;
    let mut app = App::default();
    let (at, limit) = (Method::POST, BodyLimit(2 * MAX_SIZE));
    let seen = Arc::clone(&tally);
    match route.as_str() {
        "read" => {
            app.routes.add(
                at,
                "/",
                limit,
                straumr_server::web::Handler::future(move |req| {
                    seen.handled.add();
                    read(req)
                }),
            );
        }
        "read-sync" => {
            app.routes.add(
                at,
                "/",
                limit,
                straumr_server::web::Handler::limited(&parallel, move |req| {
                    let _inside = seen.placed.enter();
                    seen.handled.add();
                    let reply = read_sync(req);
                    hold();
                    reply
                }),
            );
        }
        "collected" => {
            app.routes.add(
                at,
                "/",
                limit,
                straumr_server::web::Handler::collected_bytes(&parallel, move |_, body| {
                    let _inside = seen.placed.enter();
                    seen.handled.add();
                    hold();
                    count(body.len())
                }),
            );
        }
        "multipart" => {
            app.routes.add(
                at,
                "/",
                limit,
                straumr_server::web::Handler::future(move |req| {
                    seen.handled.add();
                    form(req)
                }),
            );
        }
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    }

    let shape = Shape::post(size(bytes)?, framing == "sized", route == "multipart");
    let before = std::cell::Cell::new(0);
    let after = std::cell::Cell::new(0);
    let ran = serving::run(
        Plan {
            common: &common,
            app,
            admission: serving::admission(standing.connections + 16, 16)?,
            shape,
            work: "standing",
            args: standing.args(),
            opens: Box::new(|| before.set(tally.handled.get())),
            held: None,
            closes: Box::new(|| after.set(tally.handled.get())),
            probes: false,
            may_tell: |_| false,
        },
        report,
        setup,
    )?;
    let handled = after.get() - before.get();
    if handled != standing.requests || ran.count("answered")? != handled {
        return Err(format!("{handled} calls of the handler").into());
    }
    if tally.placed.most() > places {
        return Err(format!("{} in {places} places", tally.placed.most()).into());
    }
    standing.put(report);
    report.describe(field::ROUTE, route);
    report.describe(field::FRAMING, framing);
    report.measure(field::SIZE, bytes);
    report.measure(field::HOLD_US, hold_us);
    let megabytes = (standing.requests * bytes) as f64 / 1e6;
    let rate = megabytes / ran.window.as_secs_f64();
    report.measure(field::MB_PER_S, rate);
    if placed {
        report.measure(field::PLACES, places);
        report.measure(field::MOST_PLACED, tally.placed.most());
    }
    Ok(ran.finished)
}
