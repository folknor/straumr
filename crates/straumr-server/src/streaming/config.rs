use super::*;
use crate::{EventSink, tuning::streaming as tuning};
#[cfg(test)]
use std::num::NonZeroUsize;
use straumr_base::time::Timeout;
/// What a client that leaves before it has its answer takes along.
///
/// To notice it, the server has to read on, and then takes the end of the
/// client's input for its departure. A client can also close its sending side
/// alone and wait for the answer. That client gets only what is ready when the
/// server looks, where this says that something ends, so [`Ignore`](Self::Ignore)
/// is the default.
///
/// What the client sends meanwhile is kept, up to 16 KiB. Of more than that the
/// rest is dropped, and the connection closes after the reply. A request body
/// that the application may still ask for is not dropped. If it is chunked, or
/// larger than that, a client that has filled the 16 KiB is not seen leaving
/// until the application has read on, or let go of the body.
///
/// A connection that ends over this reports [`crate::Cancelled::InputEnded`]. A
/// read of the request body, or a write, that fails because the client has left
/// says so itself, as it does without this. A TLS 1.2 client that has said goodbye gets
/// its answer to that if there is room for it at once.
///
/// On HTTP/2 a client can also cancel one request, and leaves that one alone.
/// Every server notices at once, also while a handler is at work, since it
/// reads on in any case.
///
/// Keep the default immediate end on asynchronous TLS streams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnDisconnect {
    /// Nothing. The server finds out when it next has something to send. On
    /// HTTP/2 a handler that goes on can still read all of an upload that had come
    /// in whole. After a reset, the first retained upload may exceed 1 MiB.
    /// While any of it remains, later resets retain a complete remainder
    /// only if it fits within 1 MiB in aggregate. Losing the entire
    /// connection leaves all completed uploads available to their handlers.
    #[default]
    Ignore,
    /// Drop the source of a streamed reply while it has nothing to send. An
    /// asynchronous source is dropped soon after. A synchronous one on a worker
    /// is told so once it flushes or has filled a block. On HTTP/1.1 with
    /// [`blocking::Server`](crate::web::blocking::Server) it has the thread of the
    /// connection, and finds out by writing.
    /// On HTTP/2 a half-close leaves handlers and ready replies alone. Each
    /// source that waits, even later, loses only its own stream and reports
    /// [`crate::Cancelled::InputEnded`] for that stream.
    EndReply,
    /// Also drop the future of a handler, and of the layers around it, while it
    /// waits, for a place under a [`Concurrency`](super::Concurrency) limit too.
    /// Work that has to be finished whatever the client does
    /// belongs in a task of its own. Synchronous code cannot be interrupted, and
    /// neither can async code that it calls, behind a synchronous layer for
    /// one: that goes on, and its reply is dropped.
    EndRequest,
}
#[derive(Clone, Copy)]
pub(super) enum WorkPhase {
    Handler,
    Source,
}
impl OnDisconnect {
    pub(super) fn watches(self, phase: WorkPhase) -> bool {
        match self {
            Self::Ignore => false,
            Self::EndRequest => true,
            Self::EndReply => matches!(phase, WorkPhase::Source),
        }
    }
}
#[derive(Clone, Debug)]
pub struct Config {
    /// Uses the same TCP timers as the callback server.
    pub transport: crate::TransportConfig,
    pub exchange: crate::ExchangeConfig,
    /// What each buffer of a connection may keep while that waits for its next request. A
    /// larger one is let go of as soon as there is nothing more to read, and made anew for that
    /// request. That costs a busy connection little. The default is 1 KiB, so the heads of small
    /// replies need no new buffer. Zero keeps nothing.
    ///
    /// It does not count the state of a connection, nor what is there of the next request.
    pub idle_buffer_bytes: usize,
    /// Time waiting for each [`crate::PROGRESS_BYTES`] bytes of decoded upload progress.
    /// It runs from a read
    /// that finds nothing until more comes, also if that read is given up.
    pub upload_timeout: Timeout,
    /// For the whole body of a request, however it comes.
    pub upload_total: Timeout,
    #[cfg(test)]
    pub(crate) upload_events: NonZeroUsize,
    /// Per-read silence budget for Tokio response sources and asynchronous
    /// sources on the blocking drivers. It covers the filters too: what counts is
    /// that something comes out of them. In an event stream that is quiet
    /// between two events that can be a [`heartbeat`](Self::heartbeat).
    pub silence: Timeout,
    /// How often the server aims to send a [`HEARTBEAT`](sse::HEARTBEAT) in an
    /// asynchronous event stream that is quiet between two events: one of
    /// [`Reply::sse`], [`Reply::sse_chunks`] or `runtime::sse`. One
    /// that goes out begins the `silence` anew, shows whatever is between the
    /// server and the client that the connection is in use, and finds out if the
    /// client is gone. If half of `silence` is
    /// shorter, that counts. With [`straumr_base::time::Timeout::Off`] there are none, and
    /// `silence` ends such a stream as it does any other reply.
    pub heartbeat: Timeout<crate::NonZeroDuration>,
    /// Whether a client that leaves ends the work on its request.
    pub on_disconnect: OnDisconnect,
    /// HTTP/2, for the clients that want it. `None` leaves everybody with
    /// HTTP/1.1. [`serve_connection`](crate::web::serve_connection) does so in any case.
    #[cfg(feature = "h2")]
    pub http2: Option<Http2>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            transport: crate::TransportConfig::default(),
            exchange: crate::ExchangeConfig::streaming(),
            idle_buffer_bytes: tuning::DEFAULT_IDLE_BUFFER_BYTES,
            upload_timeout: Timeout::After(tuning::DEFAULT_UPLOAD_TIMEOUT),
            upload_total: Timeout::Off,
            #[cfg(test)]
            upload_events: const { NonZeroUsize::new(tuning::UPLOAD_EVENTS).unwrap() },
            silence: Timeout::After(tuning::DEFAULT_SILENCE),
            heartbeat: const {
                Timeout::After(crate::NonZeroDuration::new(tuning::DEFAULT_HEARTBEAT).unwrap())
            },
            on_disconnect: OnDisconnect::Ignore,
            #[cfg(feature = "h2")]
            http2: Some(Http2::default()),
        }
    }
}
/// What a connection that you drive yourself has of its surroundings. A clone has the same, so
/// make one for all the connections of an accept loop. The server of a listener has its own.
#[derive(Clone)]
pub struct Resources {
    /// Where the synchronous work of its requests runs. How much of that at once is for
    /// [`App::max_workers`](crate::web::App::max_workers) to say, and for the [`Workers`] of a reply that has its own.
    pub threads: Threads,
    /// Where it reports what it has dealt with itself.
    pub events: EventSink,
}
impl Default for Resources {
    /// [`Threads::shared`], and nobody hears the events.
    fn default() -> Self {
        EventSink::default().into()
    }
}
/// With [`Threads::shared`].
impl From<EventSink> for Resources {
    fn from(events: EventSink) -> Self {
        Self {
            threads: Threads::shared(),
            events,
        }
    }
}
