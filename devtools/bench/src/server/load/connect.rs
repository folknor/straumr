//! The connection modes use the same load generator and connection accounting. Keep the mode with the measured outcome in each record.
//!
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
use super::{Common, Shape};
use crate::common::{Args, Report, observe};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use straumr_bench::figure::field;
use straumr_diagnostics::{Event, EventRef};
use straumr_server::web::App;
use straumr_server::{BodyLimit, FinalStatus, ListenerEvent, Method, Response};

/// Connections that were told to go, as the server's diagnostics have it.
static EVICTED: AtomicU64 = AtomicU64::new(0);
/// What it told of beside that and its coming and going: how often, and the first. The
/// channel for its events has room for some alone, and evictions fill it.
static TROUBLES: AtomicU64 = AtomicU64::new(0);
static TROUBLE: OnceLock<Event> = OnceLock::new();

fn hear(event: EventRef<'_>) {
    use straumr_server::telemetry::Event as Server;
    // Of an RSA key that two handshakes have at once.
    if event == straumr_crypto::telemetry::Event::RsaBlindingCacheBusy {
        return;
    }
    match event.get() {
        Some(Server::ServerEvicted { .. }) => {
            EVICTED.fetch_add(1, Relaxed);
        }
        Some(
            Server::ServerListening { .. }
            | Server::ServerAccepted { .. }
            | Server::ServerTlsEstablished { .. }
            | Server::ServerEventsDropped { .. }
            | Server::ServerStopping {
                kind: straumr_server::StopKind::Graceful,
                ..
            },
        ) => {}
        Some(Server::ServerDrained { report, .. }) if report.survivors() == 0 => {}
        _ => {
            TROUBLES.fetch_add(1, Relaxed);
            let _first = TROUBLE.set(event.retain());
        }
    }
}

const CONTENT: &[u8] = &[super::wire::FILL; 64];

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let common = Common::enter(args)?;
    let mode = args.string("mode")?;
    let closer = args.string("closer")?;
    let clients = args.u64("clients")?;
    let places = args.u64("places")?;
    let connections = args.u64("connections")?;
    let wait_us = args.u64("wait-us")?;
    let evicts = mode == "evict";
    args.finish()?;
    observe(hear)?;
    super::pin::to(&common.cpus.server)?;
    let tally = Arc::new(Tally::default());
    let helper = Helper::start(Duration::from_micros(wait_us))?;
    let mut app = App::default();
    let waits = (mode == "queue").then(|| helper.clone());
    let seen = Arc::clone(&tally);
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            seen.handled.add();
            let (seen, wait) = (Arc::clone(&seen), waits.as_ref().map(Helper::wait));
            async move {
                if let Some(wait) = wait {
                    let _inside = seen.placed.enter();
                    wait.await;
                }
                Response::new(FinalStatus::OK).body(CONTENT)
            }
        }),
    );

    let shape = Shape {
        close: closer == "server",
        ..Shape::get(CONTENT.len())
    };
    let ends = if evicts { "evicted" } else { &closer };
    let standing = if evicts { places } else { 0 };
    let warmup = (connections / 20).clamp(1, 1000);
    let (before, after) = (Cell::new(Reading::default()), Cell::new(Reading::default()));
    #[derive(Clone, Copy, Default)]
    struct Reading {
        handled: u64,
        evicted: u64,
    }
    let counts = || Reading {
        handled: tally.handled.get(),
        evicted: EVICTED.load(Relaxed),
    };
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
        setup,
    )
    .map_err(|error| match TROUBLE.get() {
        None => error,
        Some(first) => format!(
            "{error}; {} troubles, such as {first:?}",
            TROUBLES.load(Relaxed)
        )
        .into(),
    })?;
    if let Some(first) = TROUBLE.get() {
        let troubles = TROUBLES.load(Relaxed);
        return Err(format!("the server told of {troubles} troubles, such as {first:?}").into());
    }
    let handled = after.get().handled - before.get().handled;
    let evicted = after.get().evicted - before.get().evicted;
    if handled != connections || ran.count("answered")? != handled {
        return Err(format!("{handled} calls of the handler").into());
    }
    if mode == "queue" && helper.late().len() != handled {
        return Err(format!("{} waits for {handled} calls", helper.late().len()).into());
    }
    let survivors = ran.count("survivors")?;
    if evicts {
        // Over all of the run, since a place can be made in one phase and taken in
        // the next. Nothing else has closed any.
        let (made, closed) = (EVICTED.load(Relaxed), ran.count("closed")?);
        if made != closed || survivors > places || closed < warmup + connections {
            return Err(format!(
                "{made} evictions, {closed} connections closed and {survivors} left"
            )
            .into());
        }
        report.measure(field::SPARE_EVICTIONS, closed - warmup - connections);
    }
    if tally.placed.most() > places {
        return Err(format!("{} in {places} places", tally.placed.most()).into());
    }
    report.describe(field::MODE, &mode);
    report.describe(field::CLOSER, closer);
    report.measure(field::CLIENTS, clients);
    report.measure(field::PLACES, places);
    report.measure(field::ASKED_CONNECTIONS, connections);
    report.measure(field::EVICTIONS, evicted);
    if mode == "queue" {
        report.measure(field::WAIT_US, wait_us);
        report.measure(field::MOST_PLACED, tally.placed.most());
        serving::put_late(report, &helper)?;
    }
    Ok(ran.finished)
}
