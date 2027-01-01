//! `server-bodies`: one upload from each of `--connections` times `--depth` slots at
//! once, all of which lack their last byte until `--settle-ms` after the start.
//! What the server keeps of them by then is the result, and then what becomes of
//! them. The observation has a fixed length, whatever the server does, so that a
//! server that takes less of them cannot hold it up.
//!
//! * `--route collected`: a `Handler::collected_bytes` receives a body before it asks for one
//!   of `--places`, or waits among the `--queue`.
//! * `sync`: a `Handler::limited` takes the place first, and then reads.

use super::app::{self, Tally};
use super::serving::{self, Plan};
use super::stats::resident_kib;
use super::{Common, MAX_SIZE, Shape, size, upload};
use crate::common::{Args, Report};
use std::cell::Cell;
use std::sync::Arc;
use straumr_bench::figure::field;
use straumr_server::web::App;
use straumr_server::{BodyLimit, FinalStatus, ListenerEvent, Method, Response};

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let common = Common::enter(args)?;
    let route = args.string("route")?;
    let connections = args.u64("connections")?;
    let depth = args.u64("depth")?;
    let bytes = args.u64("size")?;
    let places = args.u64("places")?;
    let queue = args.u64("queue")?;
    // Well within the time that the servers give an upload that stands still.
    let settle_ms = args.u64("settle-ms")?;
    args.finish()?;
    super::pin::to(&common.cpus.server)?;
    let tally = Arc::new(Tally::default());
    let parallel = app::places(places, queue)?;
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| {
            std::future::ready(Response::new(FinalStatus::OK))
        }),
    );
    let (at, limit) = (Method::POST, BodyLimit(MAX_SIZE));
    let seen = Arc::clone(&tally);
    if route == "collected" {
        app.routes.add(
            at,
            "/upload",
            limit,
            straumr_server::web::Handler::collected_bytes(&parallel, move |_, body| {
                let _inside = seen.placed.enter();
                seen.handled.add();
                upload::count(body.len())
            }),
        );
    } else {
        app.routes.add(
            at,
            "/upload",
            limit,
            straumr_server::web::Handler::limited(&parallel, move |req| {
                let _inside = seen.placed.enter();
                seen.handled.add();
                upload::read_sync(req)
            }),
        );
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
        setup,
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
        )
        .into());
    }
    if tally.placed.most() > places {
        return Err(format!("{} in {places} places", tally.placed.most()).into());
    }
    report.describe(field::ROUTE, route);
    report.measure(field::ASKED_CONNECTIONS, connections);
    report.measure(field::DEPTH, depth);
    report.measure(field::SIZE, bytes);
    report.measure(field::PLACES, places);
    report.measure(field::QUEUE, queue);
    report.measure(field::SETTLE_MS, settle_ms);
    report.measure(field::BODIES, bodies);
    report.measure(field::RSS_HELD_KIB, held.get());
    let grown = held.get() as f64 - ran.resident as f64;
    report.measure(field::HELD_KIB_PER_BODY, grown / bodies as f64);
    Ok(ran.finished)
}
