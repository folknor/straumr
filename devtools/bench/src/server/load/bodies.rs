//! `server-bodies`: one upload from each of `--connections` times `--depth` slots at
//! once, all of which lack their last byte until `--settle-ms` after the start.
//! What the server keeps of them by then is the result, and then what becomes of
//! them. The observation has a fixed length, whatever the server does, so that a
//! server that takes less of them cannot hold it up.
//!
//! * `--route collected`: a `collected_route` receives a body before it asks for one
//!   of `--places`, or waits among the `--queue`.
//! * `sync`: a `sync_route` takes the place first, and then reads.

use super::app::{self, Tally};
use super::serving::{self, Plan};
use super::stats::{resident_kib, us};
use super::{Common, MAX_CONNECTIONS, MAX_SIZE, MAX_STREAMS, MAX_WORKERS, Shape, size, upload};
use crate::common::{Args, Markers, Outcome, Report};
use std::cell::Cell;
use std::sync::Arc;
use straumr_server::web::App;
use straumr_server::{BodyLimit, FinalStatus, ListenerEvent, Method, Response};

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let common = Common::enter(args)?;
    let route = args.choice("route", &["collected", "sync"])?;
    let connections = args.bounded("connections", 1, MAX_CONNECTIONS)?;
    let depth = args.bounded("depth", 1, MAX_STREAMS)?;
    let bytes = args.bounded("size", 2, MAX_SIZE)?;
    let places = args.bounded("places", 1, MAX_WORKERS)?;
    let queue = args.bounded("queue", 0, 1 << 20)?;
    // Well within the time that the servers give an upload that stands still.
    let settle_ms = args.bounded("settle-ms", 1, 20_000)?;
    if !common.h2 && depth > 1 {
        return Err(args.reject("--depth: an upload on HTTP/1.1 has its connection for itself"));
    }

    args.finish()?;
    crate::network::own(report)?;
    super::pin::to(&common.cpus.server)?;
    let tally = Arc::new(Tally::default());
    let parallel = app::places(places, queue)?;
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| {
        std::future::ready(Response::new(FinalStatus::OK))
    });
    let (at, limit) = (Method::POST, BodyLimit(MAX_SIZE));
    let seen = Arc::clone(&tally);
    if route == "collected" {
        app.collected_route(at, "/upload", limit, &parallel, move |_, body| {
            let _inside = seen.placed.enter();
            seen.handled.add();
            upload::count(body.len())
        });
    } else {
        app.sync_route(at, "/upload", limit, &parallel, move |req| {
            let _inside = seen.placed.enter();
            seen.handled.add();
            upload::read_sync(req)
        });
    }

    let shape = Shape {
        path: "/upload".to_owned(),
        ..Shape::post(size(bytes)?, true, false)
    };
    let held = Cell::new(0);
    let ran = serving::run(
        Plan {
            common: &common,
            app,
            admission: serving::admission(connections + 16, 16)?,
            shape,
            work: "bodies",
            args: vec![
                ("connections", connections.to_string()),
                ("depth", depth.to_string()),
                ("settle-ms", settle_ms.to_string()),
            ],
            opens: Box::new(|| {}),
            held: Some(Box::new(|| {
                held.set(resident_kib()?);
                Ok(())
            })),
            closes: Box::new(|| {}),
            probes: false,
            // A refusal may count as the failure of an upload.
            may_tell: |event| {
                matches!(
                    event,
                    ListenerEvent::Failure { .. } | ListenerEvent::Refused { .. }
                )
            },
        },
        report,
        markers,
    )?;
    let bodies = connections * depth;
    let answered = ran.count("answered")?;
    let (refused, late) = (ran.count("refused_503")?, ran.count("late_408")?);
    // One that is late may have had its place, and a handler that read in vain.
    let handled = tally.handled.get();
    if answered + refused + late != bodies || !(answered..=answered + late).contains(&handled) {
        return Err(format!(
            "{answered} answers, {refused} refusals and {late} too late for {bodies} uploads, \
             {handled} of them handled"
        ));
    }
    if tally.placed.most() > places {
        return Err(format!("{} in {places} places", tally.placed.most()));
    }
    report.put("route", route);
    report.put("connections", connections);
    report.put("depth", depth);
    report.put("size", bytes);
    report.put("places", places);
    report.put("queue", queue);
    report.put("settle_ms", settle_ms);
    report.put("bodies", bodies);
    report.put("rss_held_kib", held.get());
    let grown = held.get() as f64 - ran.resident as f64;
    report.put("held_kib_per_body", us(grown / bodies as f64));
    Ok(())
}
