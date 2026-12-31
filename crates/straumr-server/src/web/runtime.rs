//! Tokio drivers. Shutdown closes the listeners, wakes idle readers and gives
//! active handlers and upgraded sessions a shared drain budget. If the last
//! listener fails, the returned error carries a [`ServeFailure`] with the
//! listener error and the drain report.
//!
//! Pass an array or vector of listeners to [`Server::tcp`] to share one
//! admission budget. Use [`Server::serve`] for a mix of transports.
//!
//! `Server` bounds connection count, queue length and admission wait. Its
//! `config` controls the HTTP read and write budgets. Add an application
//! deadline with [`App::request_timeout`](crate::web::App::request_timeout) where handlers need one. The
//! deadline ends when a handler returns a reply, so event streams can
//! stay open. The server sends a heartbeat in a quiet one every
//! [`Config::heartbeat`](super::Config::heartbeat). Producers should watch [`ContextInfo::stop`](super::ContextInfo::stop) to
//! finish during drain.
//! [`Config::on_disconnect`](super::Config::on_disconnect) drops one, or a handler, whose client has left.
//!
//! ```no_run
//! use std::time::Duration;
//! use straumr_server::{BodyLimit, Response, web::{App, runtime::Server}};
//! use tokio::net::TcpListener;
//!
//! async fn serve(listener: TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<straumr_server::DrainReport> {
//!     let mut app = App::default();
//!     app.request_timeout(straumr_server::Timeout::After(Duration::from_secs(15)));
//!     app.route(straumr_server::Method::POST, "/heartbeat", BodyLimit(1 << 20), |req| async move {
//!         let read = req.body().collect(BodyLimit(1 << 20)).await;
//!         read.map(|_| Response::new(straumr_server::FinalStatus::NO_CONTENT))
//!     });
//!     let mut server = Server::new(app);
//!     server.admission.max_connections = 256;
//!     server.admission.admission_timeout = straumr_server::Timeout::After(Duration::from_secs(1));
//!     server.tcp(listener, stop).await
//! }
//! ```
pub use crate::streaming::runtime::Server;
pub use crate::streaming::runtime::{Listener, Listeners, ServeFailure, Stream, sse};
#[cfg(unix)]
pub use crate::streaming::runtime::{Local, UnixStream};

use super::{App, Config, ContextInfo, Handoff, Resources};
use tokio::io::{AsyncRead, AsyncWrite};

/// Drive one stream of your own. Give it a Unix socket as a `runtime::UnixStream`, which finds
/// out if the client takes no more output and never will.
///
/// If the application has answered with [`Reply::upgrade`](super::Reply::upgrade), the
/// connection comes back once that is sent, with the state that the reply had.
///
/// A stop of [`ContextInfo::stop`] ends the wait for a request, also with half a head, and the
/// connection says goodbye. On HTTP/2 the goodbye begins once the connection sees the stop, and a
/// request that comes in just before can still be served. One that is served goes on, for as long
/// as `connection_timeout` lets it.
///
/// What went wrong and was answered goes to [`Resources::events`], for the connection that
/// `info` names. What ends the connection is returned, and nowhere else. A client that is
/// gone by the time the connection is closed has not failed, as with
/// [`blocking::serve_connection`](crate::blocking::serve_connection). Only a streamed
/// reply without a length to an HTTP/1.0 client needs that end, and has failed then in
/// [`crate::Phase::Response`].
pub async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    cfg: Config,
    info: ContextInfo,
    resources: Resources,
) -> Result<Option<Handoff<S>>, crate::ConnectionError> {
    crate::streaming::runtime::serve_connection(stream, app, cfg, info, resources).await
}

#[cfg(unix)]
impl Local {
    pub async fn serve(
        self,
        server: Server<App>,
        stop: impl Future<Output = ()>,
    ) -> std::io::Result<crate::DrainReport> {
        // Dropping the listener releases the path owner as the drain begins.
        server.serve([Listener::Local(self)], stop).await
    }
}
