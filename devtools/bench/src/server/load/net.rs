//! A network of the run's own: one loopback device, nobody's firewall, and nobody
//! else's connections.
//!
//! On the host's own loopback every connection takes a place in the firewall's
//! table of connections, if there is a firewall, and keeps it for two minutes after
//! its end. A run of a few seconds fills that table. Then the system drops
//! connections, those of the whole host included, and tells nobody. Without that,
//! what the firewall does with each packet would still be in the figures.

use crate::common::{Failure, Outcome};
use std::os::unix::process::CommandExt as _;
use std::process::Command;

/// Set for the second start, with what the first has made for it.
const INSIDE: &str = "SERVER_LOAD_NETWORK";

/// Start this process again in a network of its own, unless it is there. It stays
/// the same process, the one that is measured, and the generator it starts gets the
/// same network. Before anything else, since nothing of this start is left.
pub fn enter() -> Outcome {
    if std::env::var_os(INSIDE).is_some() {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
    let error = Command::new(straumr_test_support::require_path("unshare"))
        .args(["--user", "--map-current-user", "--keep-caps", "--net", "--"])
        .args(["sh", "-c", "ip link set lo up && exec \"$0\" \"$@\""])
        .arg(exe)
        .args(std::env::args_os().skip(1))
        .env(INSIDE, "own")
        .exec();
    Err(format!("starting in a network of its own: {error}"))
}

/// That it is one: no device but the loopback.
pub fn check() -> Result<(), Failure> {
    let devices = std::fs::read_to_string("/proc/self/net/dev").map_err(|e| e.to_string())?;
    let devices = devices.lines().filter(|line| line.contains(':')).count();
    if devices == 1 {
        Ok(())
    } else {
        Err(format!("{devices} network devices, and not the run's own"))
    }
}
