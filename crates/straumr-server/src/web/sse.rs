//! Server-sent events and streaming responses.
use super::Reply;
use crate::Response;
use futures_lite::AsyncRead;
use std::io;

/// Encode one event. Write a comment heartbeat during quiet periods.
pub fn event(id: Option<&str>, name: Option<&str>, data: &str) -> io::Result<String> {
    let mut out = String::new();
    for (key, value) in [("id", id), ("event", name)] {
        if let Some(v) = value {
            if v.contains(['\r', '\n', '\0']) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            out.push_str(&format!("{key}: {v}\n"));
        }
    }
    for line in data.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        out.push_str("data: ");
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    Ok(out)
}
pub const HEARTBEAT: &[u8] = b": keep-alive\n\n";

impl Reply {
    /// An event stream written from a closure, as [`writer`](Self::writer).
    /// Format events with [`event`] and `flush` after each. Between
    /// events, wait with [`super::ContextInfo::wait_stop`] and send
    /// [`HEARTBEAT`].
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_server::{BodyLimit, web::{App, Reply, sse}};
    ///
    /// let mut app = App::default();
    /// app.blocking_route(straumr_server::Method::GET, "/clock", BodyLimit(0), |req| {
    ///     let info = req.info;
    ///     Reply::events(move |out| {
    ///         while !info.wait_stop(Duration::from_secs(1)) {
    ///             out.write_all(sse::event(None, None, "tick")?.as_bytes())?;
    ///             out.flush()?;
    ///         }
    ///         Ok(())
    ///     })
    /// });
    /// ```
    pub fn events(
        producer: impl FnOnce(&mut dyn io::Write) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self::writer(event_stream(), None, producer)
    }
    pub fn sse(reader: impl AsyncRead + Unpin + Send + 'static) -> Self {
        Self::stream(event_stream(), None, reader)
    }
}
fn event_stream() -> Response {
    Response::new(crate::FinalStatus::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache, no-transform")
        .header("x-accel-buffering", "no")
}
