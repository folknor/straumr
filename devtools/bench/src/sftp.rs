//! The SFTP decoder and idle sessions.
//!
//! `sftp-decode --arm decoder` feeds `straumr_sftp::proto::Decoder` a
//! stream of DATA replies built here; `--arm session` downloads a file
//! through `Sftp::from_io` from a server thread in this process.
//! `sftp-idle --case idle` holds `sftp-server` sessions open over a window
//! whose cost the sidecar reads; `--case stop-to-join` closes sessions whose
//! stderr a descendant still holds and times how long the workers take to
//! go.

mod decode;
mod idle;
mod session;

use crate::common::{Args, Markers, Outcome, Report};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    match name {
        "sftp-decode" => Some(sftp_decode(args, report, markers)),
        "sftp-idle" => Some(idle::run(args, report, markers)),
        "stderr-holder" => Some(idle::holder(args)),
        _ => None,
    }
}

fn sftp_decode(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let arm = args.choice("arm", &["decoder", "session"])?;
    report.put("arm", arm.as_str());
    if arm == "decoder" {
        decode::run(args, report, markers)
    } else {
        session::run(args, report, markers)
    }
}
