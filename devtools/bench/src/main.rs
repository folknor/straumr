//! `straumr-bench SUBCOMMAND --NAME VALUE ...`: the instruments the script
//! benches in `brokkr.d/benches-*.toml` drive, one subcommand per workload.
//!
//! Each runs a fixed amount of work through the crates' public API,
//! between `WINDOW_START` and `WINDOW_END` markers, and prints a `key=value`
//! block on stderr (`common::Report`): the phase times, the work done, what
//! proves the intended path ran. Benches measure time only: CPU, context
//! switches, faults and I/O over the window come from `brokkr sidecar` on
//! the WINDOW phase. Exit status 0 done, 1 failed, 2 usage.
//!
//! The workloads live in one module per family, each owning its own
//! subcommands through `run`, which answers `None` for a name it does not
//! own.

mod common;
mod crypto;
mod fixtures;
mod http;
mod http_client;
mod pki;
mod proxy;
mod server;
mod sftp;
mod tls_stream;
mod ws;

use common::{Args, Markers, Outcome, Report};
use std::process::ExitCode;

/// One family's dispatch: `None` when it does not own `name`.
type Family = fn(&str, &mut Args, &mut Report, &Markers) -> Option<Outcome>;

const FAMILIES: &[Family] = &[
    crypto::run,
    pki::run,
    http::run,
    http_client::run,
    server::run,
    proxy::run,
    tls_stream::run,
    ws::run,
    sftp::run,
    fixtures::run,
];

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let Some((name, rest)) = words.split_first() else {
        eprintln!("usage: straumr-bench SUBCOMMAND --NAME VALUE ...");
        return ExitCode::from(2);
    };
    let mut args = match Args::parse(rest) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let markers = Markers::open();
    let mut report = Report::default();
    let outcome = FAMILIES
        .iter()
        .find_map(|family| family(name, &mut args, &mut report, &markers));
    let Some(outcome) = outcome else {
        eprintln!("error: no subcommand {name:?}");
        return ExitCode::from(2);
    };
    match outcome
        .and_then(|()| args.finish())
        .and_then(|()| report.emit())
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
