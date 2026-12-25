//! The SFTP decoder, transfers, requests about files, and sessions as they
//! open, idle and close.
//!
//! `sftp-decode --arm decoder` feeds `straumr_sftp::proto::Decoder` a
//! stream of DATA replies built here; `--arm session` downloads a file
//! through `Sftp::from_io` from a server thread in this process.
//! `sftp-idle --case idle` holds `sftp-server` sessions open over a window
//! whose cost the sidecar reads; `--case stop-to-join` closes sessions whose
//! stderr a descendant still holds and times how long the workers take to
//! go.
//!
//! The rest runs both drivers, against a server thread of this process
//! (`server`) or `sftp-server`: `sftp-transfer` uploads and downloads
//! (`transfer`), `sftp-ops`, `sftp-list` and `sftp-release` make requests about
//! files (`ops`), and `sftp-session` and `sftp-close` open and close sessions
//! (`sessions`). `open` has what they share.

mod decode;
mod idle;
mod open;
mod ops;
mod server;
mod session;
mod sessions;
mod transfer;

use crate::common::{Args, Markers, Outcome, Report};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    match name {
        "sftp-decode" => Some(sftp_decode(args, report, markers)),
        "sftp-idle" => Some(idle::run(args, report, markers)),
        "sftp-transfer" => Some(transfer::run(args, report, markers)),
        "sftp-ops" => Some(ops::ops(args, report, markers)),
        "sftp-list" => Some(ops::list(args, report, markers)),
        "sftp-release" => Some(ops::release(args, report, markers)),
        "sftp-session" => Some(sessions::churn(args, report, markers)),
        "sftp-close" => Some(sessions::close(args, report, markers)),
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
