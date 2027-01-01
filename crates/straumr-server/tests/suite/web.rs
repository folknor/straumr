#![cfg(feature = "web")]
use crate::support;

mod body_limits;
#[cfg(feature = "multipart")]
mod parts;
#[cfg(any(feature = "compression", feature = "files"))]
mod response_coding;
#[cfg(feature = "files")]
mod static_files;

use futures_lite::future::block_on;
use std::sync::Arc;
use straumr_server::{
    OwnedRequestHead, Response,
    web::{App, Config, blocking},
};
use support::Running;
fn fails() -> Response {
    panic!("test handler panic")
}
fn head(fields: &str) -> OwnedRequestHead {
    let fields = fields.lines().map(|line| {
        let (name, value) = line.split_once(':').unwrap();
        (name, value.trim_ascii().as_bytes())
    });
    OwnedRequestHead::build(
        &straumr_server::Method::GET,
        "/path?q=a%2Bb",
        std::iter::once(("Host", b"example".as_slice())).chain(fields),
        &Default::default(),
    )
    .unwrap()
}
/// The same answer in memory and from the blocking server.
fn wire(app: &Arc<App>, msg: &str) -> String {
    let out = block_on(app.exchange(msg.as_bytes(), Config::default())).unwrap();
    let out = String::from_utf8(out).unwrap();
    let mut server = blocking::Server::new(App::default());
    server.app = Arc::clone(app);
    let running = Running::start(server);
    let live = running.ask(msg);
    running.finish();
    let undated = |s: &str| {
        let lines = s.split_inclusive("\r\n");
        lines
            .filter(|l| !l.starts_with("date:"))
            .collect::<String>()
    };
    assert_eq!(undated(&out), undated(&live));
    out
}
mod admission;
mod credentials;
mod forwarding;
mod handoff;
mod in_process;
mod lifecycle;
mod request_coding;
mod requests;
mod responses;
mod router;
mod routes;
mod watch;
mod workers;
