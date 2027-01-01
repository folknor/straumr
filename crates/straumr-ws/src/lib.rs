//! WebSocket (RFC 6455), client and server.
//!
//! The protocol is a sans-IO engine, [`Connection`]: bytes in, messages out,
//! and the other way round, with every size bounded. Two drivers run it over
//! a stream the caller opened, TLS or not:
//!
//! - [`blocking`], over any `Read + Write`;
//! - `tokio` (feature `tokio`, off by default), over any
//!   `AsyncRead + AsyncWrite`, with halves two tasks can hold.
//!
//! With the feature `dial`, off by default too, both also have a `dial` that
//! takes a `ws://` or `wss://` URL and opens the stream itself, with TLS,
//! through proxies, and within a deadline: see `Dialer`.
//!
//! [`blocking::accept`] and layered shutdown use [`straumr_host::stream::Punctual`].
//! Timed sockets, TLS over them and server takeovers implement it.
//! Without `tls` and `dial` this crate does not depend on straumr-tls.
//!
//! For sans-IO openings use [`ClientOpening`] on the client and [`ServerOpening`] on the server.
//!
//! ## A blocking client
//!
//! ```no_run
//! use std::net::TcpStream;
//! use std::time::{Duration, Instant};
//! use straumr_ws::{
//!     ClientHandshake, ConnectionOptions, Cutoff, Limits, Transport, WsUrl, blocking::{self, TimedSocket},
//! };
//!
//! let url = WsUrl::parse("ws://127.0.0.1:9222/devtools/page/1")?;
//! let stream = TimedSocket::new(TcpStream::connect((url.host(), url.port()))?)?;
//! let options = ConnectionOptions::new()
//!     .with_limits(Limits::new().with_max_message(1 << 30))
//!     .with_write_timeout(Duration::from_secs(30));
//! let handshake = ClientHandshake::template().with_connection(options);
//! let deadline = Cutoff::after(std::sync::Arc::clone(straumr_host::SystemClock::shared()), Duration::from_secs(10));
//! // The socket runs no TLS, and a `wss` URL would be refused here.
//! let destination = url.over(Transport::Plain)?;
//! let (mut ws, _protocol) = blocking::connect_until(stream, destination, &handshake, &deadline)?;
//! ws.send_text(r#"{"id":1,"method":"Page.enable"}"#)?;
//! println!("{:?}", ws.read()?.as_text());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## A server behind any HTTP server
//!
//! For straumr-server use [`AcceptPolicy::upgrade`] and return
//! [`RequestRefusal::response`] on failure.
//!
//! For other servers, [`ServerHandshake::from_request`] takes the method, the target, and the
//! header fields as `(name, value)` pairs. [`AcceptPolicy::check`] authorizes
//! the upgrade and supplies the 101 fields. The HTTP server sends them,
//! then hands over the stream and
//! whatever bytes it had read past the head.
//!
//! ```
//! use straumr_ws::{AcceptPolicy, ConnectionOptions, Limits, ServerHandshake};
//!
//! # let headers = [("Host", &b"a.example"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
//! #     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
//! #     ("Sec-WebSocket-Protocol", b"jmap")];
//! let policy = AcceptPolicy::new()
//!     .with_protocols(&["jmap"])?
//!     .with_connection(ConnectionOptions::new().with_limits(Limits::new().with_max_message(64 * 1024)));
//! let handshake = ServerHandshake::from_request(&straumr_ws::Method::GET, "/ws", headers)?;
//! let decision = policy.check(&handshake)?; // Origin, Host, subprotocol
//! for (name, value) in decision.response_fields() {
//!     // Add each to a `101 Switching Protocols` response.
//!     # let _ = (name, value);
//! }
//! let connection = decision.into_connection();
//! // blocking::WebSocket::from_upgraded(stream, &leftover, connection)
//! # let _ = connection;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A refusal ([`RequestRefusal`]) knows its HTTP [`status`](RequestRefusal::status).
//! Without an HTTP server, [`blocking::accept`] and its async counterpart read
//! the request from the stream themselves.
//!
//! ## Handling errors
//!
//! Only [`WsError`] ends the WebSocket and carries a [`close_code`](WsError::close_code).
//! A [`SendRefusal`] leaves the send unqueued. An [`AllocationFailed`] from
//! [`Event::to_message`] leaves the borrowed event and connection intact.
//! [`Connection::advance_output`] distinguishes a rejected count from a
//! failure after the bytes were written with [`AdvanceError`].
//! Drivers report these connection failures as [`Error::Protocol`], refused
//! sends as [`Error::Send`] or [`Error::Closed`], and missing opening entropy
//! as [`Error::Setup`]. See [`Error::interruption`] for interrupted I/O.
//!
//! ## What is enforced
//!
//! Masking direction, reserved bits and opcodes, control-frame rules,
//! minimal length encoding, fragmentation order, UTF-8 as it arrives, close
//! codes, and the [`Limits`] on frames and messages. A violation fails the
//! connection with the matching close code ([`WsError::close_code`]). Pings
//! are answered and Close frames echoed by the engine: an application must
//! not answer a Ping itself.
//!
//! What a peer sends cannot grow memory past the budgets: reassembly grows
//! with the bytes that arrive, never with the length a header claims, and a
//! message that stops arriving times out ([`Keepalive`], [`Keepalive::DEFAULT_MESSAGE_TIMEOUT`] by default).
//! Both drivers free unused buffers on quiet reads. A client retains its
//! masking batch until [`Connection::release_memory`] frees it too.
//!
//! There are no extensions. A server rejects malformed offers and declines
//! valid ones by omission. A client fails a server that accepts one.
//! A compressed frame is a protocol error, refused from its header.
//!
//! ## Broadcast
//!
//! A [`PreparedMessage`] is encoded once and cheap to clone: put a clone in
//! each subscriber's queue.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

// In this order, each on those before it: what all share, the engine, the openings, the drivers.
mod budget;
mod memory;
pub mod model;
mod reports;
pub mod telemetry;
mod transport;
mod tuning;

mod engine;

mod opening;

pub mod blocking;
#[cfg(feature = "dial")]
mod dial;
pub mod driver;
#[cfg(any(feature = "dial", feature = "tokio"))]
mod locks;
#[cfg(feature = "tokio")]
pub mod tokio;

/// Compiles the examples of the README.
#[cfg(all(doctest, feature = "dial"))]
#[doc = include_str!("../README.md")]
struct Readme;

/// For `entropy::EntropySource`, which the functions that take a source of randomness take.
pub use straumr_base::entropy;
pub use straumr_base::ids::ConnectionId;
pub use straumr_base::time::{
    Clock, Cutoff, Deadline, NonZeroDuration, Reading, Remaining, Sleep, TimeBase, TimeSource,
    Timeout,
};
pub use straumr_base::{OperatorError, WithCauses};
/// HTTP types used by the handshake adapters.
pub use straumr_http_core::{HttpRule, Method, RefusalStatus, Status, Transport};

pub use budget::{Budget, InvalidLimit};
pub use memory::AllocationFailed;
pub use model::{PolicyRefusal, Role};
pub use transport::{IoOperation, TransportFailure};

pub use engine::{
    AdvanceError, CloseCode, CloseFrame, Connection, ConnectionOptions, Data, Event, GiveUp,
    InvalidControl, Keepalive, Limits, Message, MessageKind, Moment, Outgoing, OutputLoss,
    OwnedCloseFrame, Polled, PreparationLimits, PreparedMessage, Received, SendRefusal, Sender,
    State, Stats, Tick, TransportAction, ValueError, WsError, frame,
};

pub use opening::client::{
    Challenge, ClientHandshake, ClientOpening, ClientOptions, ClientRequest, NotOpened, Opened,
    OpeningResponse, PreparationError, Refusal, ResponseRejected, ResponseRejectionKind,
};
pub use opening::server::{
    AcceptPolicy, Accepted, Decision, Endpoint, Negotiated, OriginPolicy, RefusalHead,
    RequestRefusal, Requested, ResponseFields, ServerHandshake, ServerOpening, Upgrade,
    WrongUpgradeState,
};
pub use opening::{
    AcceptKey, ConfigError, Destination, Fed, HeadError, HeaderFault, Subprotocol,
    SubprotocolFault, UrlError, WsUrl, accept_key,
};

#[cfg(feature = "dial")]
pub use dial::{DialError, DialFailure, Dialer, Stage, UpgradeIo};
pub use driver::error::{DriverAborted, Error, Interruption, InterruptionCause, IoFailure, Resume};
pub use driver::opening::OPENING_TIMEOUT;
/// The connections, for the connector, the TLS policy and the resolver that a [`Dialer`] takes and the
/// errors that it returns.
#[cfg(feature = "dial")]
pub use straumr_dial;

#[cfg(test)]
mod tests {
    #[test]
    fn test_public_types_send_and_sync_compile() {
        fn assert<T: Send + Sync>() {}
        assert::<crate::Connection>();
        assert::<crate::ServerHandshake>();
        assert::<crate::ClientHandshake>();
        assert::<crate::ClientOpening>();
        assert::<crate::Opened<'static>>();
        assert::<crate::Limits>();
        assert::<crate::AcceptPolicy>();
        assert::<crate::OriginPolicy>();
        assert::<crate::ServerOpening>();
        assert::<crate::Accepted>();
        assert::<crate::PreparedMessage>();
        assert::<crate::Message>();
        assert::<crate::Keepalive>();
        assert::<crate::Stats>();
        assert::<crate::Sender<'static>>();
        assert::<crate::WsUrl>();
    }

    #[test]
    fn test_connection_inline_size_at_most_512_bytes() {
        // Many idle connections: the inline part is what an idle one costs
        // once its buffers are released.
        let size = core::mem::size_of::<crate::Connection>();
        assert!(size <= 512, "size_of::<Connection>() = {size}");
    }
}
