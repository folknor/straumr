//! Shared fixtures are checked for unused code here. Tests that own process state run separately.

#[path = "../support/bind.rs"]
mod bind;
#[cfg(all(
    feature = "web",
    feature = "tokio",
    feature = "json",
    feature = "form",
    feature = "multipart"
))]
#[path = "../support/dial.rs"]
mod dial;
#[path = "../support/mod.rs"]
mod support;

mod blocking;
mod callback;
mod cancellation;
mod concurrency;
mod disconnect;
mod extract;
mod failures;
mod filter;
#[cfg(feature = "h2")]
mod http2;
mod making_room;
mod refusals;
#[path = "../support/script.rs"]
mod script;
mod streams;
mod stub;
mod upgraded;
mod web;
mod web_blocking;
