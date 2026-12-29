//! `server-connect`: `--connections` connections with one request each, made by
//! `--clients` at once.
//!
//! * `--mode churn`: there are at least twice as many `--places` as clients, and the
//!   connection is over with its reply. `--closer client` says goodbye and waits for
//!   the server's, `--closer leaver` goes without waiting, `--closer server` has the
//!   request ask for that. None of them is a failure of anything, and the run fails
//!   if the server tells of one.
//! * `queue`: there are fewer places than clients, and a handler keeps its place
//!   for `--wait-us` without a thread, so that the others wait for one.
//! * `evict`: every place is taken by an idle connection before the window opens.
//!   Nobody closes any, so each new connection needs one of those to go. The
//!   server may have more of them go than it needs: a place that was made for one
//!   peer and comes too late for that is not counted on for the next.

use super::app::{Helper, Tally};
use super::serving::{self, Plan};
use super::{Common, MAX_CONNECTIONS, Shape};
use crate::common::{Args, Markers, Outcome, Report, observe};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use straumr_diagnostics::Event;
use straumr_server::web::App;
use straumr_server::{BodyLimit, FinalStatus, ListenerEvent, Method, Response};

/// Connections that were told to go, as the server's diagnostics have it.
static EVICTED: AtomicU64 = AtomicU64::new(0);
/// What it told of beside that and its coming and going: how often, and the first. The
/// channel for its events has room for some alone, and evictions fill it.
static TROUBLES: AtomicU64 = AtomicU64::new(0);
static TROUBLE: OnceLock<Event> = OnceLock::new();

fn hear(event: Event) {
    match event {
        Event::ServerEvicted { .. } => {
            EVICTED.fetch_add(1, Relaxed);
        }
        // The last is of an RSA key that two handshakes have at once.
        Event::ServerListening { .. }
        | Event::ServerAccepted { .. }
        | Event::ServerTlsEstablished { .. }
        | Event::ServerEventsDropped { .. }
        | Event::ServerStopping { forced: false, .. }
        | Event::ServerDrained { survivors: 0, .. }
        | Event::RsaBlindingCacheBusy => {}
        trouble => {
            TROUBLES.fetch_add(1, Relaxed);
            let _first = TROUBLE.set(trouble);
        }
    }
}

/// As many as have a source address of their own, with some to spare.
const MOST: u64 = 8_000_000;

const CONTENT: &[u8] = &[super::wire::FILL; 64];

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let common = Common::enter(args)?;
    let mode = args.choice("mode", &["churn", "queue", "evict"])?;
    let closer = args.choice("closer", &["client", "leaver", "server"])?;
    let clients = args.bounded("clients", 1, 1024)?;
    let places = args.bounded("places", 1, MAX_CONNECTIONS)?;
    let connections = args.bounded("connections", 1, MOST)?;
    let wait_us = args.bounded("wait-us", 1, 10_000_000)?;
    let evicts = mode == "evict";
    if connections < clients {
        return Err(args.reject(format!(
            "--connections {connections}: at least one for each client"
        )));
    }
    if mode == "queue" && places >= clients {
        return Err(args.reject(format!("--places {places}: nobody queues among {clients}")));
    }
    if mode != "queue" && places < 2 * clients {
        return Err(args.reject(format!("--places {places}: twice --clients or more")));
    }
    if closer == "server" && common.h2 {
        return Err(args.reject("--closer server: for HTTP/1.1"));
    }
    if closer != "client" && evicts {
        return Err(args.reject(format!("--closer {closer}: not where nobody closes")));
    }

    args.finish()?;
    crate::network::own(report)?;
    observe(hear)?;
    super::pin::to(&common.cpus.server)?;
    let tally = Arc::new(Tally::default());
    let helper = Helper::start(Duration::from_micros(wait_us))?;
    let mut app = App::default();
    let waits = (mode == "queue").then(|| helper.clone());
    let seen = Arc::clone(&tally);
    app.route(Method::GET, "/", BodyLimit(0), move |_| {
        seen.handled.add();
        let (seen, wait) = (Arc::clone(&seen), waits.as_ref().map(Helper::wait));
        async move {
            if let Some(wait) = wait {
                let _inside = seen.placed.enter();
                wait.await;
            }
            Response::new(FinalStatus::OK).body(CONTENT)
        }
    });

    let shape = Shape {
        close: closer == "server",
        ..Shape::get(CONTENT.len())
    };
    let ends = if evicts { "evicted" } else { &closer };
    let standing = if evicts { places } else { 0 };
    let warmup = (connections / 20).clamp(1, 1000);
    let (before, after) = (Cell::new((0, 0)), Cell::new((0, 0)));
    let counts = || (tally.handled.get(), EVICTED.load(Relaxed));
    let ran = serving::run(
        Plan {
            common: &common,
            app,
            admission: serving::admission(places, clients)?,
            shape,
            work: "connect",
            args: vec![
                ("clients", clients.to_string()),
                ("connections", connections.to_string()),
                ("standing", standing.to_string()),
                ("warmup", warmup.to_string()),
                ("ends", ends.to_owned()),
            ],
            opens: Box::new(|| {
                before.set(counts());
                helper.forget();
            }),
            held: None,
            closes: Box::new(|| after.set(counts())),
            probes: true,
            // In evict each new connection ends an old one, and in the others one that the
            // client has ended can be taken for idle.
            may_tell: |event| matches!(event, ListenerEvent::Evicted { .. }),
        },
        report,
        markers,
    )
    .map_err(|error| match TROUBLE.get() {
        None => error,
        Some(first) => format!(
            "{error}; {} troubles, such as {first:?}",
            TROUBLES.load(Relaxed)
        ),
    })?;
    if let Some(first) = TROUBLE.get() {
        let troubles = TROUBLES.load(Relaxed);
        return Err(format!(
            "the server told of {troubles} troubles, such as {first:?}"
        ));
    }
    let handled = after.get().0 - before.get().0;
    let evicted = after.get().1 - before.get().1;
    if handled != connections || ran.count("answered")? != handled {
        return Err(format!("{handled} calls of the handler"));
    }
    if mode == "queue" && helper.late().len() != handled {
        return Err(format!("{} waits for {handled} calls", helper.late().len()));
    }
    let survivors = ran.count("survivors")?;
    if evicts {
        // Over all of the run, since a place can be made in one phase and taken in
        // the next. Nothing else has closed any.
        let (made, closed) = (EVICTED.load(Relaxed), ran.count("closed")?);
        if made != closed || survivors > places || closed < warmup + connections {
            return Err(format!(
                "{made} evictions, {closed} connections closed and {survivors} left"
            ));
        }
        report.put("spare_evictions", closed - warmup - connections);
    }
    if tally.placed.most() > places {
        return Err(format!("{} in {places} places", tally.placed.most()));
    }
    report.put("mode", &mode);
    report.put("closer", closer);
    report.put("clients", clients);
    report.put("places", places);
    report.put("connections", connections);
    report.put("evictions", evicted);
    if mode == "queue" {
        report.put("wait_us", wait_us);
        report.put("most_placed", tally.placed.most());
        serving::put_late(report, &helper);
    }
    Ok(())
}
