//! Direct streams use two pipes per session. The SSH workload instead
//! runs an encrypted peer inside each duplex transport.
#[cfg(not(straumr_sftp_peer))]
use straumr_test_sftp as _;

mod decode;
#[cfg(straumr_sftp_peer)]
mod open;
#[cfg(straumr_sftp_peer)]
mod ops;
#[cfg(straumr_sftp_peer)]
mod server;
#[cfg(straumr_sftp_peer)]
mod session;
#[cfg(straumr_sftp_peer)]
mod sessions;
#[cfg(straumr_sftp_peer)]
mod ssh;
#[cfg(straumr_sftp_peer)]
mod transfer;

use crate::common::{Args, Report};
use straumr_bench::figure::field;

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
        #[cfg(not(straumr_sftp_peer))]
        "session" => {
            Err(crate::common::Class::Unavailable.error("the session arm needs straumr_sftp_peer"))
        }
        #[cfg(straumr_sftp_peer)]
        "session" => session::run(args, report, setup),
        _ => Err(args.reject("unknown SFTP decode arm")),
    }
}
