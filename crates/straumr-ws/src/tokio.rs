//! The async driver (feature `tokio`), over any `AsyncRead + AsyncWrite`: a
//! `TcpStream`, a TLS stream, an in-memory pipe.
//!
//! ```
//! use straumr_ws::{CloseCode, CloseFrame, Message, tokio as ws};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let (client, server) = tokio::io::duplex(1024);
//! let server = tokio::spawn(async move {
//!     let mut ws = ws::accept(server).await?;
//!     while let Some(Ok(message)) = ws.recv().await {
//!         if message.is_data() {
//!             ws.send(message).await?;
//!         }
//!     }
//!     Ok::<(), straumr_ws::Error>(())
//! });
//!
//! let mut ws = ws::connect(client, straumr_ws::Destination::new("a.example", "/")?).await?;
//! ws.send("hello").await?;
//! assert_eq!(ws.recv().await.transpose()?, Some(Message::text("hello")));
//! ws.close(CloseFrame::new(CloseCode::NORMAL, "bye")?).await?;
//! ws.finish().await?;
//! server.await??;
//! # Ok(())
//! # }
//! ```
//!
//! ## Cancellation
//!
//! Every future here can be dropped at any await, in a `select!` or under a
//! `timeout`, and the connection goes on. Two things to know:
//!
//! - [`feed`](WebSocket::feed) either queued the message or did not touch the
//!   connection. [`send`](WebSocket::send) is `feed` and then
//!   [`flush`](WebSocket::flush): dropped in the second half, the message is
//!   queued and goes out with the next write, so sending it again sends it
//!   twice. A cancelled [`close`](WebSocket::close) is the same: calling it
//!   again gives [`Error::Closed`], and `flush`, a receive, or `finish` goes on.
//! - A message returned by [`recv`](WebSocket::recv) is gone from the
//!   connection; one not returned yet is still there.
//!
//! ## Who drives the connection
//!
//! There is no background task. Receiving does the protocol's work: it writes
//! the Pongs and the Close echo, and runs the timers of the
//! [`Keepalive`]. A connection nobody receives on answers
//! nothing and times nothing out. So a long send belongs next to a receive,
//! not in front of one: [`split`](WebSocket::split) gives the two halves to
//! two tasks, or to two branches of a `select!`.
//!
//! [`recv`](WebSocket::recv) returns the peer's Close once the echo is
//! written (and, for a server, the stream shut down), or the close timeout
//! passed. A caller can drop the connection as soon as it sees it.
//!
//! Idle time is judged when a read finds nothing. A read that the stream puts
//! off (tokio does that to a task that has used its share of a turn) says
//! nothing about the peer, so an idle timeout waits for one that was made.
//!
//! A send to a peer that has stopped reading waits for as long as the stream does. Give the
//! connection a [write timeout](crate::ConnectionOptions::with_write_timeout), in the
//! [`AcceptPolicy`] or the [`ClientHandshake`], and it ends with
//! [`crate::WsError::WriteTimeout`] instead, whichever half finds out. That
//! is no `timeout` around a [`send`](WebSocket::send), which would leave the message queued. It covers what
//! a receive writes too. [`set_keepalive`](WebSocket::set_keepalive) changes the other
//! timers of an open connection.
//!
//! Linux does not say so if the peer of a Unix socket has shut down reading and keeps the
//! socket, so a send over `tokio::net::UnixStream` waits then too. Put the socket into the
//! `UnixStream` of this module first, and TLS over that. `dial` does it by itself.
//!
//! ## The end
//!
//! One deadline, the close timeout of the keepalive, runs from the first of
//! this end's Close, the peer's, and a failure. Past it nothing more is handed
//! to the stream, though a TLS stream may still send what it took before;
//! receiving drops messages and looks only for the peer's Close, within
//! its [search](crate::ConnectionOptions::with_close_search). If shutdown could flush abandoned
//! bytes, drop the stream to tear it down. Otherwise the driver can still
//! try shutdown at expiry.
//!
//! Messages leave in order. A Close queued behind data that the peer does not
//! read may never leave, and the deadline ends the wait for it.
//!
//! A stream that cannot be written may still hold what the peer said, and why
//! it left, or that can be on its way. So after a write failure receiving goes on for up to a
//! second from the first time that it needs input, and never past the close timeout, with everything
//! that comes. Then it reports the failure. [`finish`](WebSocket::finish) does not wait for an answer.
//!
//! If the stream or the clock panics, the panic goes on in the call that ran into
//! it, and the connection is over. The other half is woken and gets an
//! [`Error::Io`]. A Close of the peer that was waiting for its echo comes before
//! that, and an error that was waiting to be told comes instead of it. Neither the
//! stream nor the clock is used after that.
//!
//! ## Memory
//!
//! A connection waiting for input holds no buffers. One that is sending holds
//! up to [`Limits::send_ahead`](crate::Limits::send_ahead) bytes of queued messages, or one message when that is larger: a
//! [`feed`](WebSocket::feed) that does not fit waits. A Pong waits behind what
//! is queued.
//!
//! ## `Stream` and `Sink`
//!
//! [`WebSocket`], [`RecvHalf`], and [`SendHalf`] implement
//! `futures_core::Stream` and `futures_sink::Sink<Message>`. The methods do
//! the same, without another crate.
//!
//! If the receiver is polling, `SendHalf::start_send` can buffer one item
//! until that poll ends. The buffer retains at most the output budget in data
//! storage or one bounded control payload. The engine then
//! tries to queue the item. A Close starts
//! its deadline at that point, with the rules then in force. A refusal
//! (including a peer Close that got there first) reaches the next sending
//! operation, even after [`RecvHalf::reunite`]. Flush to learn the outcome.
#[cfg(test)]
use std::time::Instant;

use std::{
    fmt,
    future::poll_fn,
    io,
    ops::ControlFlow,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker, ready},
};
use straumr_base::{
    RankedGuard, nothing_locked,
    panics::{contain, discard},
    wakers::{CallerWaker, wake_all},
};

use ::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::driver::port::{Input, PolledPort, Port, Stream as _};
use crate::driver::{HandBack, Output};
use handshake::TokioStream;
#[cfg(test)]
use std::pin::pin;
use straumr_base::time::{Clock, Deadline};
pub use straumr_host::TokioClock;
#[cfg(unix)]
pub use straumr_host::socket::tokio::UnixStream;
use straumr_host::stream::EndCall;
use sync_wrapper::SyncWrapper;

use crate::driver::{Attempts, Error, ReadFeedback, ReadPlan, Request, Session, Step, Suspension};
use crate::engine::{
    CloseCode, Connection, Keepalive, Limits, Message, Moment, Received, State, Stats,
};
use crate::locks::{ParkedLock, SlotsLock};
use crate::model::Role;
use crate::opening::client::ClientHandshake;
use crate::opening::server::AcceptPolicy;
use crate::reports::Reports;

#[cfg(feature = "dial")]
pub use crate::dial::tokio::{Stream, dial};

use crate::tuning::STACK_READ;

mod handles;
mod pump;
#[cfg(test)]
mod tests;
mod timer;
mod turn;
mod wakers;
use timer::Timer;
use turn::{Side, Turn};
use wakers::Wakers;

struct Core<S> {
    stream: S,
    driver: Session,
    // Only while whole. Split moves this into Admission, accessible even
    // during checkout. Keeping it boxed leaves the handle two words wide.
    refusal: Option<Error>,
    output_end: straumr_host::stream::OutputEnd,
    /// A poll did. The driver is at its end, and the clock may be what panicked.
    panicked: Option<crate::driver::DriverAborted>,
    clock: straumr_base::Shared<dyn Clock>,
    start: crate::driver::epoch::Epoch,
    timer: Option<Timer>,
    /// Both halves share the timer for the earlier deadline.
    wanted: [Option<straumr_base::time::Reading>; 2],
    /// An explicit flush is under way, since this many of them were done.
    flushing: Option<u64>,
}

use crate::engine::Outgoing;

mod handshake;
pub use handshake::{accept, accept_until, accept_with, connect, connect_until, connect_with};

/// That of the runtime this is called in.
fn own_clock() -> Result<straumr_base::Shared<dyn Clock>, Error> {
    Ok(Arc::new(TokioClock::try_current().map_err(|_| Error::Runtime)?).into())
}

// ---------------------------------------------------------------------------
// The public types

/// A WebSocket over an async stream.
///
/// # Examples
///
/// See the [module](self).
pub struct WebSocket<S> {
    // Exclusive access lets connection() and get_ref() lend references
    // directly. A parked core would require a lock guard for either.
    /// Boxed, since an `async fn` that is given a socket has room for it twice,
    /// as argument and as local, and so has each one that wraps it.
    core: Box<Core<S>>,
    wakers: Arc<Wakers>,
}

/// The receiving half, from [`WebSocket::split`]. It does the protocol's work:
/// without it being polled, Pings go unanswered and no timeout fires.
///
/// # Examples
///
/// See [`WebSocket::split`].
pub struct RecvHalf<S>(Arc<Shared<S>>);

/// The sending half, from [`WebSocket::split`].
///
/// # Examples
///
/// See [`WebSocket::split`].
pub struct SendHalf<S>(Arc<Shared<S>>);

mod handoff;
use handoff::Shared;
