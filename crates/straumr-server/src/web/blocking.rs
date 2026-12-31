//! An [`App`](crate::web::App) on plain threads and `std` sockets, without an async runtime.
//!
//! A connection has a thread while it has work: a request, its upload, its
//! streamed reply, a session taken over. Synchronous handlers
//! ([`App::blocking_route`](crate::web::App::blocking_route)) may block as they like. Async ones work too, as
//! long as they need no particular runtime. One that waits, for a
//! [`Concurrency`](super::Concurrency) limit, a channel or a timer of its own,
//! has no thread meanwhile, and goes on with any thread of the server. It takes
//! what has arrived of its upload itself, and while it waits for more a thread does that. An async handler or layer
//! that still waits when the connection is over, by `connection_timeout`, the
//! end of `drain_timeout` or an abort, is dropped, and with
//! [`EndRequest`](super::OnDisconnect::EndRequest) also once its client has left.
//! Behind a synchronous layer it keeps that one's thread, and cannot be ended.
//! Between requests, and before the first, a connection waits on a readiness poller (epoll, kqueue, or
//! `poll` where neither exists) and costs its socket and its parked state.
//! So does a [`Reply::session`](super::Reply::session) between its events and
//! while its peer is slow to take what it sent, which suits many mostly idle
//! WebSockets. Finished threads wait a while for
//! the next connection that has work before they end.
//! Async response sources have a per-read [`Config::silence`](super::Config::silence) budget, and an
//! event stream has heartbeats within that, see [`Config::heartbeat`](super::Config::heartbeat).
//! [`Config::on_disconnect`](super::Config::on_disconnect) ends a source whose client has left. A
//! synchronous one runs on the connection's thread, also behind filters or
//! compressed, and holds it for as long as it takes.
//!
//! A connection of HTTP/2 has many requests at a time and at most one thread, which
//! its async handlers and sources take turns on. Synchronous ones each run on
//! another thread there, under [`App::max_workers`](crate::web::App::max_workers), and beyond that the answer is
//! 503.
//!
//! ```no_run
//! use std::{fs, io, net::TcpListener, sync::atomic::{AtomicU64, Ordering}, time::Duration};
//! use straumr_server::{BodyLimit, Response, web::{App, Request, blocking::Server}};
//!
//! fn store(req: Request) -> io::Result<Response> {
//!     // Each has a name of its own until it is whole, so one that breaks off replaces nothing.
//!     static NEXT: AtomicU64 = AtomicU64::new(0);
//!     let part = format!("upload.{}.part", NEXT.fetch_add(1, Ordering::Relaxed));
//!     let received = fs::File::create(&part)
//!         .and_then(|mut file| io::copy(&mut req.body().blocking(), &mut file))
//!         .and_then(|_size| fs::rename(&part, "upload"));
//!     if received.is_err() {
//!         let _ = fs::remove_file(&part);
//!     }
//!     received?;
//!     Ok(Response::new(straumr_server::FinalStatus::NO_CONTENT))
//! }
//!
//! fn main() -> io::Result<()> {
//!     let mut app = App::default();
//!     app.permissive_cors();
//!     app.blocking_route(straumr_server::Method::PUT, "/file", BodyLimit(1 << 30), store);
//!     app.blocking_route(straumr_server::Method::GET, "/hello/:name", BodyLimit(0), |req| {
//!         Response::text(straumr_server::FinalStatus::OK, req.param("name").unwrap().as_str())
//!     });
//!     let mut server = Server::new(app)
//!         .tcp(TcpListener::bind("127.0.0.1:8080")?)
//!         .tcp(TcpListener::bind("[::1]:8080")?);
//!     server.admission.max_connections = 128;
//!     server.admission.drain_timeout = straumr_server::Timeout::After(Duration::from_secs(5));
//!     let stop = server.shutdown_handle();
//!     std::thread::spawn(move || {
//!         let _ = io::stdin().read_line(&mut String::new());
//!         stop.shutdown();
//!     });
//!     server.serve()?;
//!     Ok(())
//! }
//! ```
//!
//! A stop closes idle connections and lets requests in progress finish within
//! `drain_timeout`. Long replies and upgraded sessions see it through
//! [`ContextInfo::stop`](super::ContextInfo::stop) and [`ContextInfo::wait_stop`](super::ContextInfo::wait_stop). What is left then
//! has its socket shut. Running code cannot be interrupted otherwise.
pub use crate::streaming::blocking::Server;
pub use crate::streaming::blocking::{Event, Next, Notify, ServeFailure, Session, Stream};
