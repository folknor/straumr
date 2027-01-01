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

#[cfg(target_os = "linux")]
#[path = "generated/proxy.rs"]
pub(crate) mod commands;

#[cfg(not(target_os = "linux"))]
use straumr_proxy as _;
