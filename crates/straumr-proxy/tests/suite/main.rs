//! Shared fixtures are checked for unused code here. Tests that own process state run separately.

mod scripted;
#[path = "../support/mod.rs"]
pub(crate) mod support;

mod discovery;
mod failover;
mod forwarding;
mod goodbye;
mod http;
mod logins;
mod network;
mod proxy_tls;
#[cfg(feature = "pac")]
mod settings;
mod shared;
mod socks;
mod time;
mod tunnel;

#[cfg(feature = "http-connector")]
fn dial_target(url: &str, deadline: straumr_dial::Cutoff) -> straumr_dial::Target {
    straumr_dial::Target {
        origin: straumr_dial::OriginHost::from_url(url.parse().unwrap()).unwrap(),
        address: None,
        preferred_protocol: straumr_dial::HttpProtocol::Http1,
        context: straumr_dial::DialContext::new(Default::default()),
        driver: straumr_dial::Driver::Blocking,
        deadline,
        requirement: straumr_dial::RouteRequirement::Any,
    }
}
