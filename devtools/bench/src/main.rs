//! `straumr-bench SUBCOMMAND --NAME VALUE ...`: the instruments the script
//! benches in `brokkr.d/benches-*.toml` drive, one subcommand per workload.
//!
//! Each runs a fixed amount of work through the crates' public API,
//! between `WINDOW_START` and `WINDOW_END` markers, and prints a `key=value`
//! block on stderr (`common::Report`): the phase times, the work done, what
//! proves the intended path ran. CPU, context switches, faults and I/O over
//! the window come from `brokkr sidecar` on the WINDOW phase, and allocations
//! from a build of their own (`alloc`). Exit status 0 done, 1 failed, 2 usage.
//!
//! The workloads live in one module per family, each owning its own
//! subcommands through `run`, which answers `None` for a name it does not
//! own.

// Under its own name, see Cargo.toml.
extern crate straumr_test_support_unobserved as straumr_test_support;

use straumr_bench::{common, manifest};
mod crypto;
#[path = "generated/dispatch.rs"]
mod dispatch;
mod hpack;
mod http;
mod http_client;
mod network;
mod pki;
mod plan;
mod process;
mod proxy;
mod runtime;
mod server;
mod sftp;
mod tls_stream;
mod ws;

use common::{Args, Markers, Report};
use std::process::ExitCode;

fn main() -> ExitCode {
    let words: Vec<_> = std::env::args_os().skip(1).collect();
    let peer = words.first().is_some_and(|s| s == "--peer");
    let Some((name, rest)) = words[usize::from(peer)..].split_first() else {
        eprintln!("usage: straumr-bench SUBCOMMAND --NAME VALUE ...");
        return ExitCode::from(2);
    };
    let Some(name) = name.to_str() else {
        eprintln!("error: subcommand must be Unicode");
        return ExitCode::from(2);
    };
    if process::is_peer(name) != peer {
        eprintln!("error: unknown workload or peer {name:?}");
        return ExitCode::from(2);
    }
    let mut args = match Args::parse(rest) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = common::check_observer() {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    // Some instruments never query the CPU during their measured work.
    #[cfg(straumr_bench)]
    if let Err(e) = straumr_crypto::bench::check_environment() {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    // For as long as the process: an instrument may hand them to what outlives it.
    let markers: &'static Markers = Box::leak(Box::new(Markers::open()));
    let mut report = Report::default();
    if let Err(e) = plan::preflight(name, &mut args, &mut report) {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }
    if let Err(e) = runtime::prepare(name, &args, &mut report) {
        eprintln!("error: {e}");
        return ExitCode::from(3);
    }
    let Some(outcome) = dispatch::run(name, &mut args, &mut report, markers) else {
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
            args.failure_code()
        }
    }
}
