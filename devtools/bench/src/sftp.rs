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

use crate::common::{Args, Report};
use straumr_bench::figure::field;

#[path = "generated/sftp.rs"]
pub(crate) mod commands;

fn sftp_decode(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let arm = args.string("arm")?;
    report.describe(field::ARM, arm.as_str());
    // One byte budget makes these arms comparable. Only the decoder
    // accepts packet and feed options, checked in the generated plan.
    match arm.as_str() {
        "decoder" => decode::run(args, report, setup),
        "session" => session::run(args, report, setup),
        _ => Err(args.reject("unknown SFTP decode arm")),
    }
}
