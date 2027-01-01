#![cfg(feature = "web")]
use crate::support;

#[path = "../web/body_limits.rs"]
mod body_limits;
#[cfg(any(feature = "compression", feature = "files"))]
#[path = "../web/coding.rs"]
mod coding;
#[cfg(feature = "multipart")]
#[path = "../web/parts.rs"]
mod parts;
#[cfg(feature = "files")]
#[path = "../web/static_files.rs"]
mod static_files;

#[cfg(any(feature = "compression", all(feature = "files", any(unix, windows))))]
use futures_lite::AsyncReadExt;
use futures_lite::{future::block_on, io::Cursor};
use std::sync::Arc;
use straumr_http_core::h1::{ServerConn, ServerEvent};
use straumr_server::{
    BodyLimit, OwnedRequestHead, Response,
    web::{forwarded::*, headers::*, *},
};
use support::Running;
fn fails() -> Response {
    panic!("test handler panic")
}
fn head(fields: &str) -> OwnedRequestHead {
    let mut c = ServerConn::new();
    let msg = format!("GET /path?q=a%2Bb HTTP/1.1\r\nHost: example\r\n{fields}\r\n");
    assert_eq!(c.feed(msg.as_bytes()), msg.len());
    let ServerEvent::Request(h) = c.poll().unwrap() else {
        panic!()
    };
    h.to_owned()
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
#[path = "../web/admission.rs"]
mod admission;
#[path = "../web/forwarding.rs"]
mod forwarding;
#[path = "../web/requests.rs"]
mod requests;
#[path = "../web/responses.rs"]
mod responses;
