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
#[cfg(target_os = "linux")]
use straumr_bench::figure::field;

/// Starts this process again in a network of its own, unless it is there. It stays
/// the same process, the one that is measured. Before anything else, since nothing
/// of this start is left.
#[cfg(target_os = "linux")]
pub fn own(report: &mut crate::common::Report) -> Outcome {
    use std::os::unix::process::CommandExt as _;

    /// Set for the second start, with the network that the first one was in.
    const LEFT: &str = "BENCH_NETWORK_LEFT";

    let here = id()?;
    if let Some(left) = std::env::var_os(LEFT) {
        if left == *here {
            return Err("still in the network that was to be left".to_owned());
        }
        only_loopback()?;
        report.describe(field::ISOLATION, "linux_net");
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
    let error = std::process::Command::new(straumr_test_support::require_path("unshare"))
        .args(["--user", "--map-current-user", "--keep-caps", "--net", "--"])
        .arg(straumr_test_support::require_path("sh"))
        .args(["-c", r#""$1" link set lo up && shift && exec "$0" "$@""#])
        .arg(exe)
        .arg(straumr_test_support::require_path("ip"))
        .args(std::env::args_os().skip(1))
        .env(LEFT, here)
        .exec();
    Err(format!("starting in a network of its own: {error}"))
}

/// A run on the host network cannot be compared with an isolated run.
#[cfg(not(target_os = "linux"))]
pub fn own(_: &mut crate::common::Report) -> Outcome {
    Err("network isolation requires Linux namespaces".into())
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
    check_devices(&devices)
}

#[cfg(target_os = "linux")]
fn check_devices(devices: &str) -> Outcome {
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

#[cfg(target_os = "linux")]
#[test]
fn peer_isolation_needs_only_loopback() {
    assert!(check_devices("header\nheader\n lo: 0\n").is_ok());
    assert!(check_devices("header\nheader\n lo: 0\n eth0: 0\n").is_err());
    assert!(check_devices("").is_err());
}
