//! A blocking adapter over any `Read + Write` stream: a
//! `TcpStream`, a TLS stream, an in-memory pipe. It drives the sans-IO
//! [`Connection`] for you, the way a `std::net` program expects.
//!
//! ```
//! use std::{net::{TcpListener, TcpStream}, thread};
//! use straumr_ws::{CloseCode, Destination, Error, Message, blocking::{self, TimedSocket}};
//!
//! let listener = TcpListener::bind("127.0.0.1:0")?;
//! let addr = listener.local_addr()?;
//! let server = thread::spawn(move || -> Result<(), Error> {
//!     let stream = TimedSocket::new(listener.accept()?.0)?;
//!     let mut ws = blocking::accept(stream)?; // same-origin policy, 101 written
//!     while let Ok(message) = ws.read() {
//!         if message.is_data() {
//!             ws.send(&message)?; // echo
//!         }
//!     }
//!     ws.shutdown()
//! });
//!
//! let stream = TimedSocket::new(TcpStream::connect(addr)?)?;
//! let addr = addr.to_string();
//! let mut ws = blocking::connect(stream, Destination::new(&addr, "/")?)?;
//! ws.send_text("hello")?;
//! assert_eq!(ws.read()?, Message::Text("hello".into()));
//! ws.close(CloseCode::NORMAL)?;
//! // The peer's answer, then the end of the closing handshake.
//! assert_eq!(ws.read()?, Message::Close(Some(straumr_ws::OwnedCloseFrame::new(CloseCode::NORMAL,"").unwrap())));
//! assert!(matches!(ws.read(), Err(Error::Closed)));
//! // The end of the stream. By itself this does all of the above as well.
//! ws.shutdown()?;
//! server.join().expect("server thread")?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A read returning `WouldBlock` or `TimedOut` releases unused connection
//! buffers. The client retains its masking batch across these reads. Call
//! [`WebSocket::release_memory`] to free it too.
//!
//! ## Timeouts
//!
//! If all attempts were interrupted or put off, [`crate::InterruptionCause::Deferred`]
//! identifies the error. It carries no timeout. Give control back and use
//! [`Error::interruption`] to resume an open connection on a later turn.
//! An opening consumes its stream. A deferral ends it, with a timeout
//! if its deadline has passed.
//!
//! A read that gives `WouldBlock` or `TimedOut`, and a write or flush that
//! gives `WouldBlock`, return that error ([`Error::is_timeout`]) and leave the
//! connection intact, even in the middle of a frame. So a stream with a
//! deadline of its own ends a call when it wants to. To go on:
//!
//! - after [`read`](WebSocket::read), [`read_into`](WebSocket::read_into),
//!   [`flush`](WebSocket::flush), [`finish`](WebSocket::finish) or
//!   [`shutdown`](WebSocket::shutdown), call the same again;
//! - after [`send`](WebSocket::send), [`send_text`](WebSocket::send_text),
//!   [`send_binary`](WebSocket::send_binary), [`ping`](WebSocket::ping) or
//!   [`close`](WebSocket::close), call [`flush`](WebSocket::flush). The message
//!   was accepted, and some or all of it may have been written. To send it
//!   again can send it twice; to close again is [`Error::Closed`].
//!
//! Apart from deferral, a write error other than `WouldBlock` ends the connection.
//! This includes `TimedOut`. The timeout is then the source of a `ConnectionAborted`. That is what
//! a socket on Windows does. There it can fail for good after the timeout of a
//! read as well, although that looks like one to go on from. On Unix a `TimedOut` of the
//! system itself is a dead connection, which ends a read too. Nor do the timeouts of a
//! socket hold on Linux if signals come more often than they pass: a call that is
//! interrupted is made again, with the whole timeout, in the opening handshake as well.
//! On an open WebSocket, a whole turn of interrupted reads returns a deferral.
//!
//! So put a socket that has timeouts into a [`TimedSocket`], with a blocking
//! `straumr_tls::TlsStream` over that if there is one. Its timeouts hold, and it survives
//! them. A read whose timeout passes also says that no message had come, which the
//! [`Keepalive`] goes by. TLS sends before it reads, and only over a
//! `TimedSocket`, or a transport with `straumr_host::stream::transport::TransportWaits`, does it look for input if there is no
//! room for that. Over anything else a peer that takes nothing can be taken for one that is
//! silent. The stream that `dial` returns keeps its timeouts too, and reads whether or not there is
//! room.
//!
//! A read first writes what is left of earlier messages. Once a write of it has given its
//! timeout, the same call goes on with both at once: it returns what the peer
//! says, and sends the rest as soon as there is room. Waiting for either lasts as long as a read of
//! the stream may, so without a read timeout until one of the two happens. Once all is out, the
//! read for the message begins, with a read timeout of its own. A `TimedSocket` and the stream of
//! `dial` can do that, also under a blocking `TlsStream`, and so can a transport of your own that says
//! how with `straumr_host::stream::transport::TransportWaits::no_input`. If it has `TransportWaits` and does not say how, the call gives a timeout as soon as
//! nothing can go on. Over a stream without any of that, such as a bare `TcpStream`, the call
//! waits for input alone, and a peer that says nothing until it has the whole message waits as well:
//! there a write timeout needs a read timeout beside it, and a [`flush`](WebSocket::flush) or
//! another read after each.
//!
//! ## Timers
//!
//! The [`Keepalive`], the time to close and the
//! [write timeout](crate::ConnectionOptions::with_write_timeout) run while a call waits. A
//! [`read`](WebSocket::read) sends its Pings and goes on waiting, and none of them needs a timeout
//! on the stream. A read timeout is for a call that is to return before anything comes. A Ping
//! that goes out does not start it over. Bytes that come do, also if they are no message yet.
//!
//! That takes a stream that asks how long it may wait: a `TimedSocket`, also under a blocking
//! `TlsStream`, the stream of `dial`, an upgraded one of `straumr-server` that was taken over, and
//! any with `straumr_host::stream::transport::TransportWaits` that asks `TransportWaits::until`. **Nothing can interrupt a call of any other stream**, such as a bare
//! `TcpStream`. There the timers are looked at between the calls, so give it a read timeout and a
//! write timeout, and call `read` again after each. Allow for them in the
//! [idle timeout](crate::Keepalive::with_idle_timeout).
//!
//! The opening handshake has [`OPENING_TIMEOUT`](crate::OPENING_TIMEOUT), or the time given to
//! [`accept_until`] and [`connect_until`]. Use [`Untimed`] for a client stream whose
//! waits can only be stopped by the stream itself.
//!
//! An upgraded stream of `straumr-server` ends a read early when its server stops. That is an
//! [`crate::InterruptionCause::Recalled`]. [`Error::is_timeout`] also holds for it.
//!
//! The time is that of `std::time::Instant`, unless the connection was given another clock. Give it
//! that of the stream. Any other has to go on together with it, or the timers come late.
//!
//! ## The end
//!
//! [`shutdown`](WebSocket::shutdown) ends the connection and its stream. To drop the stream alone
//! says no `close_notify` over TLS, and input that nobody has read can make the system
//! answer with a reset, which can cost the peer the last frames. For a stream that is not
//! [`Punctual`] there is [`shutdown_with`](WebSocket::shutdown_with), which is told how to end it.
//!
//! One deadline, the close timeout of the keepalive, runs from the first of
//! this end's Close, the peer's, and a failure. Past it nothing more is handed
//! to the stream, though a TLS stream may still send what it took before, and `shutdown` tries
//! once to end the output if all of it was taken;
//! [`read`](WebSocket::read) drops messages and looks only for the peer's
//! Close, within its [search](crate::ConnectionOptions::with_close_search). A stream that cannot be
//! interrupted, see [Timers](self#timers), can go on waiting past it.
//!
//! Messages leave in order. A Close queued behind data that the peer does
//! not read may never leave, and the deadline ends the wait for it.
//!
//! A stream that cannot be written may still hold what the peer said, and why it left, or that can
//! be on its way. So [`read`](WebSocket::read) goes on for up to a second from the first time that it
//! needs input after that, and never past the close timeout, with everything that comes. Then it
//! gives the failure. The stream must report [`BoundedIo::bounded`]. A stream
//! without this guarantee is never read again after the loss, since
//! that could wait for ever: what was already received is delivered, then the failure.
//! [`finish`](WebSocket::finish) and `shutdown` do not wait for an answer.
//!
//! If the stream or the clock panics, the panic goes on in the call that ran into it, and the
//! connection is over: nothing more is read or written, and later calls give an [`Error::Io`].
//!
//! ## Replies
//!
//! [`read`](WebSocket::read) writes the automatic replies (a Pong, the Close
//! echo). A peer that does not read makes that write wait, as any write
//! does: give the connection a [write timeout](crate::ConnectionOptions::with_write_timeout) if the peer
//! is not trusted. A reply
//! that cannot be written never costs a message already received.

use std::{
    fmt, io,
    io::{Read, Write},
    sync::Arc,
};

use straumr_base::time::Clock;
pub use straumr_host::socket::{Socket, TimedSocket};
use straumr_host::{
    SystemClock,
    stream::{
        AfterWrite, Bound, BoundedIo, Exchanged, Operation, Step as Next, after_write, exchange,
        read_past_loss, read_until_loss, without_waiting,
    },
};

use crate::driver::{
    Attempts, Error, Goodbye, OutputOp, ReadFeedback, ReadPlan, Request, Session, Step, Suspension,
};
use crate::engine::{Connection, Keepalive, Message, Moment, Received};
use crate::opening::client::ClientHandshake;
use crate::opening::server::AcceptPolicy;

#[cfg(feature = "dial")]
pub use crate::dial::blocking::{Blocking, Dialled, dial};

mod port;
mod pump;
pub use port::Untimed;
mod handshake;
pub use handshake::{accept, accept_until, accept_with, connect, connect_until, connect_with};

pub use straumr_host::stream::Punctual;

/// A WebSocket over a blocking stream.
///
/// # Examples
///
/// See the [module](self) and [`WebSocket::from_upgraded`].
pub struct WebSocket<S: BoundedIo> {
    stream: S,
    driver: Session,
    start: crate::driver::epoch::Epoch,
    clock: Arc<dyn Clock>,
}

/// The reads and the writes of one call.
#[derive(Default)]
struct Operations {
    /// Consecutive interruptions from a caller-supplied blocking stream.
    interruptions: straumr_host::stream::Budget,
    read: Operation,
    write: Operation,
}

mod socket;
#[cfg(test)]
mod tests;

impl<S: BoundedIo> WebSocket<S> {
    fn bound(&self, limit: Option<crate::driver::Limit>) -> Option<Bound> {
        let limit = limit?;
        Some(Bound {
            cutoff: straumr_base::time::Cutoff::from_engine(
                Arc::clone(&self.clock),
                self.start.deadline(limit.at),
            ),
            write: limit.write,
            transport: straumr_host::stream::TransportTimeout::Keep,
        })
    }

    fn elapsed(&self) -> Moment {
        self.start
            .elapsed(straumr_base::time::now(self.clock.as_ref()))
    }
}
