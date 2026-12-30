//! The proxy crate: connections through a proxy, settings and scripts.
//!
//! * `proxy-http` (`http`): requests through `HttpConnector` by route, by what
//!   chooses the route and by the number of paths on one origin.
//! * `proxy-down` (`down`): a silent proxy before a live one, under a deadline of
//!   the caller's.
//! * `proxy-settings` (`settings`): the settings read through helper programs.
//! * `proxy-pac` (`pac`): loading a script and asking it. Only with the `pac`
//!   feature, since the engine is slow to build and no other family needs it.
//! * `proxy-tunnel` (`tunnel`): bytes through an open tunnel, against the same
//!   stream without this crate around it.
//! * `proxy-open` (`open`): opens that wait for a name server or an address,
//!   with a client that has settings for both.
//! * `proxy-peer` (`peer`): the proxies and origins of the others in a process
//!   of its own; not a bench.
//!
//! All of them run where nothing but loopback can be reached (`isolate`), which
//! takes Linux.

#[cfg(target_os = "linux")]
mod down;
#[cfg(target_os = "linux")]
mod http;
#[cfg(target_os = "linux")]
mod isolate;
#[cfg(target_os = "linux")]
mod open;
#[cfg(all(target_os = "linux", feature = "pac"))]
mod pac;
#[cfg(target_os = "linux")]
mod peer;
#[cfg(target_os = "linux")]
mod settings;
#[cfg(target_os = "linux")]
mod support;
#[cfg(target_os = "linux")]
mod tunnel;

use crate::common::{Args, Markers, Outcome, Report};
#[cfg(target_os = "linux")]
use straumr_bench::figure::field;

#[cfg(target_os = "linux")]
#[path = "generated/proxy.rs"]
mod commands;

/// This family's subcommands.
#[cfg(target_os = "linux")]
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    let result = commands::run(name, args, report, markers)?;
    if result.is_ok() && name != "proxy-peer" {
        report.describe(field::ISOLATION, "linux_net_mount");
    }
    Some(result)
}

/// This family's subcommands.
#[cfg(not(target_os = "linux"))]
pub fn run(name: &str, _: &mut Args, _: &mut Report, _: &Markers) -> Option<Outcome> {
    use straumr_proxy as _;
    name.starts_with("proxy-")
        .then(|| Err("the proxy benches need the namespaces of Linux".to_owned()))
}
