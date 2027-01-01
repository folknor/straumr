//! Maintainer-only fixture authoring. No workload dispatch or measurement.

use std::process::ExitCode;
use straumr_bench::{common, manifest};
mod fixtures;

#[expect(clippy::print_stderr, reason = "report fixture generator errors")]
fn main() -> ExitCode {
    let words = std::env::args_os().skip(1).collect::<Vec<_>>();
    let mut args = match common::Args::parse(&words) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("error: {error}");
            return 2.into();
        }
    };
    let mut report = common::Report::default();
    match fixtures::generate(&mut args, &mut report).and_then(|()| report.emit()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            args.failure_code()
        }
    }
}
