//! `straumr-bench SUBCOMMAND --NAME VALUE ...`: the instruments the script
//! benches in `brokkr.d/benches-*.toml` drive, one subcommand per workload.
//!
//! Each runs a fixed amount of work through the crates' public API,
//! between `WINDOW_START` and `WINDOW_END` markers, and prints a `key=value`
//! block on stderr (`common::Report`): the phase times, the work done, what
//! proves the intended path ran. CPU, context switches, faults and I/O over
//! the window come from `brokkr sidecar` on the WINDOW phase, and allocations
//! from a build of their own (`alloc`).
//! Public dispatch consumes setup and succeeds only with a finished sample.
//! Private peer commands never publish a measurement.

// Under its own name, see Cargo.toml.
extern crate straumr_test_support_unobserved as straumr_test_support;

use straumr_bench::{common, manifest, plan, process, runtime};
mod codec;
mod crypto;
#[path = "generated/dispatch.rs"]
mod dispatch;
mod hpack;
mod http;
mod http_client;
mod pki;
mod proxy;
mod server;
mod sftp;
mod tls_fixture;
mod tls_stream;
mod ws;

use common::{Args, Report};
use std::process::ExitCode;
use straumr_bench::window::{Markers, Setup};

fn main() -> ExitCode {
    let words: Vec<_> = std::env::args_os().skip(1).collect();
    let peer = words.first().is_some_and(|s| s == "--peer");
    if !peer && straumr_bench::network::outside().is_some() {
        eprintln!("bench-bootstrap end");
    }
    match run(&words, peer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => error.exit(peer),
    }
}
fn run(words: &[std::ffi::OsString], peer: bool) -> common::Outcome {
    use common::Class;
    let (name, rest) = words[usize::from(peer)..]
        .split_first()
        .ok_or_else(|| Class::Usage.error("expected SUBCOMMAND --NAME VALUE ..."))?;
    let name = name
        .to_str()
        .ok_or_else(|| Class::Usage.error("subcommand must be Unicode"))?;
    if process::is_peer(name) != peer {
        return Err(Class::Usage.error(format!("unknown workload or peer {name:?}")));
    }
    let mut args = Args::parse(rest).map_err(|e| e.at(Class::Usage))?;
    common::check_observer().map_err(|e| e.at(Class::Unavailable))?;
    #[cfg(straumr_bench)]
    straumr_crypto::bench::check_environment().map_err(|e| Class::Unavailable.error(e))?;
    let mut report = Report::default();
    plan::preflight(name, &mut args, &mut report)?;
    runtime::prepare(name, &mut args, &mut report).map_err(|e| e.at(Class::Unavailable))?;
    if peer {
        dispatch::peer(name, &mut args).map_err(|e| e.at(Class::Peer))?;
    } else {
        let markers = Box::leak(Box::new(Markers::open()));
        dispatch::run(name, &mut args, &mut report, Setup::start(markers))?;
    }
    args.finish()?;
    report.emit().map_err(|e| Class::Defect.error(e))
}
