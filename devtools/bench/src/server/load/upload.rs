//! `server-upload`: the same POST again and again on every connection, answered
//! with the number of bytes that the application got.
//!
//! * `--route read`: an async handler reads the body as it comes.
//! * `read-sync`: a `sync_route` does, in one of `--places`.
//! * `collected`: a `collected_route` is given all of it, in one of `--places`.
//! * `multipart`: an async handler reads it as a form with one file.
//!
//! The synchronous two can keep their place for another `--hold-us`. The queue has
//! room for every request there can be, so nobody is ever refused.

use super::app::{self, Tally};
use super::serving::{self, Plan};
use super::{Common, MAX_SIZE, MAX_WORKERS, Shape, Standing, size};
use crate::common::{Args, Markers, Outcome, Report};
use futures_lite::AsyncReadExt as _;
use std::io::{self, Read as _};
use std::sync::Arc;
use std::time::Duration;
use straumr_server::web::multipart::Limits;
use straumr_server::web::{App, Request};
use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, Response};

/// What handlers read at a time.
const BUF: usize = 16 * 1024;

/// What the servers take of all uploads of an HTTP/2 connection before the application
/// reads them. If those that wait for a place can fill it, those that have one never
/// get the rest.
const CONNECTION_WINDOW: u64 = 1 << 20;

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

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let common = Common::enter(args)?;
    let standing = Standing::parse(args)?;
    let route = args.choice("route", &["read", "read-sync", "collected", "multipart"])?;
    let framing = args.choice("framing", &["sized", "unsized"])?;
    let bytes = args.bounded("size", 1, MAX_SIZE)?;
    let places = args.bounded("places", 1, MAX_WORKERS)?;
    let hold_us = args.bounded("hold-us", 0, 10_000_000)?;
    let placed = matches!(route.as_str(), "read-sync" | "collected");
    if hold_us > 0 && !placed {
        return Err(args.reject(format!("--hold-us {hold_us}: --route {route} has no place")));
    }
    if !common.h2 && standing.depth > 1 {
        return Err(args.reject("--depth: an upload on HTTP/1.1 has its connection for itself"));
    }
    if route == "read-sync"
        && common.h2
        && places < standing.callers()
        && standing.depth * bytes >= CONNECTION_WINDOW
    {
        return Err(args.reject(
            "--route read-sync: uploads without a place could fill the window of their connection",
        ));
    }

    args.finish()?;
    crate::network::own(report)?;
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
            app.route(at, "/", limit, move |req| {
                seen.handled.add();
                read(req)
            });
        }
        "read-sync" => {
            app.sync_route(at, "/", limit, &parallel, move |req| {
                let _inside = seen.placed.enter();
                seen.handled.add();
                let reply = read_sync(req);
                hold();
                reply
            });
        }
        "collected" => {
            app.collected_route(at, "/", limit, &parallel, move |_, body| {
                let _inside = seen.placed.enter();
                seen.handled.add();
                hold();
                count(body.len())
            });
        }
        _ => {
            app.route(at, "/", limit, move |req| {
                seen.handled.add();
                form(req)
            });
        }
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
        markers,
    )?;
    let handled = after.get() - before.get();
    if handled != standing.requests || ran.count("answered")? != handled {
        return Err(format!("{handled} calls of the handler"));
    }
    if tally.placed.most() > places {
        return Err(format!("{} in {places} places", tally.placed.most()));
    }
    standing.put(report);
    report.put("route", route);
    report.put("framing", framing);
    report.put("size", bytes);
    report.put("hold_us", hold_us);
    let megabytes = (standing.requests * bytes) as f64 / 1e6;
    let rate = megabytes / ran.window.as_secs_f64();
    report.put("mb_per_s", format!("{rate:.1}"));
    if placed {
        report.put("places", places);
        report.put("most_placed", tally.placed.most());
    }
    Ok(())
}
