//! A network of the run's own: one loopback device, nobody's firewall, and nobody
//! else's connections.
//!
//! On the host's own loopback every connection takes a place in the firewall's
//! table of connections, if there is a firewall that tracks them, and keeps it for
//! two minutes after its end. One run whose connections each have a source address
//! fills that table, and so do several in a row that are bounded by the ports of
//! one address. Then the system drops connections, those of the whole host
//! included, and tells nobody. Without that, what the firewall does with each packet
//! would still be in the figures.
//!
//! Every bench whose requests go over TCP begins with [`own`]. Its peer is started
//! after that and gets the same network. The proxy benches have more to hide than
//! the network and a setup of their own (`proxy/isolate.rs`).
//!
//! Unprivileged user namespaces have to be allowed. Where they are not, `unshare`
//! says so and the run fails.

use crate::common::Outcome;

/// Starts this process again in a network of its own, unless it is there. It stays
/// the same process, the one that is measured. Before anything else, since nothing
/// of this start is left.
#[cfg(target_os = "linux")]
pub fn own() -> Outcome {
    use std::os::unix::process::CommandExt as _;

    /// Set for the second start, with the network that the first one was in.
    const LEFT: &str = "BENCH_NETWORK_LEFT";

    let here = id()?;
    if let Some(left) = std::env::var_os(LEFT) {
        if left == *here {
            return Err("still in the network that was to be left".to_owned());
        }
        return only_loopback();
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
    let error = std::process::Command::new(straumr_test_support::require_path("unshare"))
        .args(["--user", "--map-current-user", "--keep-caps", "--net", "--"])
        .args(["sh", "-c", "ip link set lo up && exec \"$0\" \"$@\""])
        .arg(exe)
        .args(std::env::args_os().skip(1))
        .env(LEFT, here)
        .exec();
    Err(format!("starting in a network of its own: {error}"))
}

/// Elsewhere the run has the host's loopback.
#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "on Linux it can fail")]
pub fn own() -> Outcome {
    Ok(())
}

/// What the system calls the network that this process is in.
#[cfg(target_os = "linux")]
pub fn id() -> Result<String, crate::common::Failure> {
    let link = "/proc/self/ns/net";
    std::fs::read_link(link)
        .map(|id| id.display().to_string())
        .map_err(|e| format!("{link}: {e}"))
}

/// That the network has no device but the loopback.
#[cfg(target_os = "linux")]
pub fn only_loopback() -> Outcome {
    let path = "/proc/self/net/dev";
    let devices = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let names: Vec<_> = devices
        .lines()
        .skip(2)
        .filter_map(|line| line.split(':').next())
        .map(str::trim)
        .collect();
    if names == ["lo"] {
        Ok(())
    } else {
        Err(format!("there is more network than loopback: {names:?}"))
    }
}
