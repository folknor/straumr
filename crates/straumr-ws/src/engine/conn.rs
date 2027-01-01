//! The connection: frame parsing, reassembly, control frames, the closing
//! handshake, and the output queue.

mod growth;
mod lifecycle;
mod recv;
mod send;
mod timers;

use crate::engine::frame::ControlPayload;
use std::sync::Arc;
use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_base::ids::ConnectionId;
use straumr_http_core::Hidden;

use crate::engine::ConnectionOptions;
use crate::engine::masks::MaskGen;
use crate::engine::{CloseFrame, Limits, Message, Stats};
use crate::memory::AllocationFailed;
use crate::model::Role;
use core::fmt;
pub use lifecycle::{GiveUp, OutputLoss, TransportAction};
use recv::Reader;
use send::Writer;
pub(super) use send::{AUTOMATIC, CONTROL_HEADROOM};
pub use send::{Outgoing, Sender};
use timers::Clock;

/// The closing-handshake state.
///
/// # Examples
///
/// ```
/// use straumr_ws::{CloseCode, Connection, State};
///
/// let mut conn = Connection::server();
/// assert_eq!(conn.state(), State::Open);
/// conn.close(CloseCode::GOING_AWAY).unwrap();
/// assert_eq!(conn.state(), State::Closing);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    /// Messages flow both ways.
    Open,
    /// This end sent a Close frame and waits for the peer's.
    Closing,
    /// Both Close frames are exchanged, or the connection failed. Flush the
    /// output, then close the transport (a server closes first; RFC 6455
    /// section 7.1.1).
    Closed,
}

/// What a [`Connection`] has for the caller after [`poll`](Connection::poll).
///
/// # Examples
///
/// ```
/// use straumr_ws::{Connection, Event};
///
/// let mut conn = Connection::server();
/// // A masked "hi" text frame from a client.
/// assert_eq!(conn.feed(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']), 8);
/// assert!(matches!(conn.poll().unwrap(), Event::Text("hi")));
/// assert!(matches!(conn.poll().unwrap(), Event::NeedInput));
/// ```
#[non_exhaustive]
pub enum Event<'a> {
    /// A complete text message, validated as UTF-8.
    Text(&'a str),
    /// A complete binary message.
    Binary(&'a [u8]),
    /// A Ping. The engine handles the Pong reply, deferring it until
    /// a write makes room if the control reserve is full.
    Ping(crate::engine::frame::ControlRef<'a>),
    /// A Pong.
    Pong(crate::engine::frame::ControlRef<'a>),
    /// The peer's Close frame (`None` when it carried no status code). If
    /// this end had not sent one, the reply is queued in the output. The
    /// connection is now [`State::Closed`].
    Close(Option<CloseFrame<'a>>),
    /// More input is needed.
    NeedInput,
    /// The connection is finished; nothing more will be read.
    Closed,
}

impl fmt::Debug for Event<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f
                .debug_tuple("Text")
                .field(&Hidden(text.as_bytes()))
                .finish(),
            Self::Binary(data) => f.debug_tuple("Binary").field(&Hidden(data)).finish(),
            Self::Ping(data) => f.debug_tuple("Ping").field(&Hidden(data)).finish(),
            Self::Pong(data) => f.debug_tuple("Pong").field(&Hidden(data)).finish(),
            Self::Close(frame) => f.debug_tuple("Close").field(frame).finish(),
            Self::NeedInput => f.write_str("NeedInput"),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

impl Event<'_> {
    /// An owned copy of a message, control frame, or Close; `None` for
    /// [`NeedInput`](Event::NeedInput) and [`Closed`](Event::Closed).
    ///
    /// # Errors
    ///
    /// Returns [`AllocationFailed`] if the copy cannot be allocated. The connection is unchanged.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Message};
    ///
    /// let mut conn = Connection::server();
    /// assert_eq!(conn.feed(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']), 8);
    /// assert_eq!(conn.poll()?.to_message()?, Some(Message::from("hi")));
    /// assert_eq!(conn.poll()?.to_message()?, None); // NeedInput
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn to_message(&self) -> Result<Option<Message>, AllocationFailed> {
        Ok(Some(match self {
            Event::Text(text) => Message::Text(crate::memory::copy_text(text)?),
            Event::Binary(data) => Message::Binary(crate::memory::copy(data)?),
            Event::Ping(data) => Message::Ping(ControlPayload::try_from(*data)?),
            Event::Pong(data) => Message::Pong(ControlPayload::try_from(*data)?),
            Event::Close(frame) => Message::Close(owned_close(*frame)?),
            Event::NeedInput | Event::Closed => return Ok(None),
        }))
    }
}

fn owned_close(
    frame: Option<CloseFrame<'_>>,
) -> Result<Option<crate::engine::OwnedCloseFrame>, AllocationFailed> {
    frame
        .map(crate::engine::OwnedCloseFrame::try_from)
        .transpose()
}

#[derive(Debug)]
/// Result of polling for an owned message or searching for Close.
pub enum Polled<T> {
    /// Data or a Ping or Pong.
    Message(T),
    /// Peer Close, with an optional code and reason.
    Close(Option<crate::engine::OwnedCloseFrame>),
    /// A search consumed a non-Close event.
    Discarded,
    /// More bytes are needed.
    NeedInput,
    /// No more events.
    Closed,
}

/// Which end this is, with what only that one needs.
enum End {
    Server,
    Client(MaskGen),
}

impl End {
    const fn role(&self) -> Role {
        match self {
            Self::Server => Role::Server,
            Self::Client(_) => Role::Client,
        }
    }
}

/// One WebSocket connection: a sans-IO state machine (RFC 6455).
///
/// Input goes in through [`feed`](Self::feed) (or
/// [`read_buf`](Self::read_buf) + [`commit`](Self::commit)); messages and
/// control frames come out of [`poll`](Self::poll) as [`Event`]s. Everything
/// to send (your messages, automatic Pong and Close replies) accumulates in
/// an output queue: write [`output`](Self::output) to the transport and
/// report how much was written with [`advance_output`](Self::advance_output).
/// A successful flush needs its own [`output_flushed`](Self::output_flushed).
/// [`transport_action`](Self::transport_action) distinguishes graceful
/// shutdown from giving up a stream with unflushed data.
///
/// Time starts at zero. Supply monotonic elapsed time with [`at`](Self::at)
/// before each batch of operations. A Close or failure starts the deadline
/// at that sample, including when polling produces the Close. After each
/// event check [`check_progress`](Self::check_progress). After a quiet read
/// use [`on_time`](Self::on_time). For the same delivery, late Close search
/// and retry behavior as the built-in drivers use [`crate::driver::Session`].
///
/// Every RFC 6455 rule is enforced: masking direction, reserved bits and
/// opcodes, control-frame size and fragmentation, minimal length encoding,
/// fragmentation order, UTF-8 validity of text (checked incrementally, so a
/// bad byte fails the connection as soon as it arrives, and a cut character as soon
/// as the length of the final frame has no room for the rest of it), and close codes.
/// A violation fails the connection with the matching close code (see
/// [`crate::WsError::close_code`]).
///
/// The output queue holds whatever you send; pacing it is the caller's job.
/// An unwritten Pong at the tail of the queue is replaced by the next
/// (RFC 6455 section 5.5.3). If control headroom is exhausted, the engine
/// keeps only the latest Ping and queues its reply as writes make room.
/// Pings are answered until the peer's Close arrives. At most one Close
/// is ever queued.
///
/// # Examples
///
/// ```
/// use straumr_ws::{Connection, Event};
///
/// let mut server = Connection::server();
/// let mut client = Connection::try_client().unwrap();
///
/// client.send_text("hello").unwrap();
/// let wire = client.output().to_vec();
/// client.advance_output(wire.len()).unwrap();
/// client.output_flushed();
///
/// assert_eq!(server.feed(&wire), wire.len());
/// match server.poll().unwrap() {
///     Event::Text(text) => assert_eq!(text, "hello"),
///     other => panic!("{other:?}"),
/// }
/// ```
pub struct Connection {
    reader: Reader,
    writer: Writer,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("id", &self.id())
            .field("role", &self.writer.role())
            .field("state", &self.state())
            .field("buffered_input", &self.reader.buffered())
            .field("pending_output", &self.buffered_output())
            .field("limits", &self.writer.session.limits)
            .finish()
    }
}

impl Connection {
    fn starting(end: End, options: &ConnectionOptions, id: ConnectionId) -> Self {
        Self {
            reader: Reader::default(),
            writer: Writer::new(end, options, id),
        }
    }

    pub(super) fn for_server(options: &ConnectionOptions, id: ConnectionId) -> Self {
        Self::starting(End::Server, options, id)
    }

    pub(super) fn for_client(
        options: &ConnectionOptions,
        id: ConnectionId,
        source: Arc<dyn EntropySource>,
    ) -> Result<Self, EntropyError> {
        let masks = MaskGen::from_source(source)?;
        Ok(Self::starting(End::Client(masks), options, id))
    }

    /// The server end of a connection whose opening handshake succeeded, with the default
    /// [`ConnectionOptions`]. Those make one with any other.
    ///
    /// # Examples
    ///
    /// ```
    /// let conn = straumr_ws::Connection::server();
    /// assert_eq!(conn.state(), straumr_ws::State::Open);
    /// ```
    #[must_use]
    pub fn server() -> Self {
        ConnectionOptions::new().server()
    }

    /// The client end with the default [`ConnectionOptions`], and masking keys from the
    /// operating system's cryptographic random source.
    ///
    /// # Errors
    ///
    /// [`straumr_base::entropy::EntropyError`] when the OS random source cannot
    /// supply the first batch of masking keys.
    ///
    /// # Examples
    ///
    /// ```
    /// let conn = straumr_ws::Connection::try_client()?;
    /// assert_eq!(conn.role(), straumr_ws::Role::Client);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_client() -> Result<Self, EntropyError> {
        ConnectionOptions::new().client()
    }

    /// Replaces the limits. The next poll checks the new incoming budgets
    /// against any frame and message still in progress. What was accepted for sending still
    /// goes out, and a message that was delivered can still be
    /// [taken](Self::detach_message).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Limits, WsError};
    ///
    /// let mut conn = Connection::server();
    /// conn.set_limits(Limits::new().try_with_max_frame(128)?);
    /// // A masked binary frame announcing 200 bytes.
    /// assert_eq!(conn.feed(&[0x82, 0xFE, 0x00, 0xC8, 1, 2, 3, 4]), 8);
    /// assert_eq!(conn.poll().unwrap_err(), WsError::FrameTooLarge);
    /// # Ok::<(), straumr_ws::InvalidLimit>(())
    /// ```
    pub fn set_limits(&mut self, limits: Limits) {
        self.writer.session.limits = limits;
    }

    /// The limits.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Connection::server().limits(), &straumr_ws::Limits::new());
    /// ```
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.writer.session.limits
    }

    /// The [read allowance](ConnectionOptions::with_close_search) for a late Close.
    #[must_use]
    pub fn close_search(&self) -> usize {
        self.writer.session.close_search
    }

    /// The number that the diagnostic events about this connection have. Nothing else in the
    /// process has it but what this is a part of: the connection that was dialled for it, or that
    /// an HTTP server gave to [`AcceptPolicy::upgrade`](crate::AcceptPolicy::upgrade).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::Connection;
    /// assert_ne!(Connection::server().id(), Connection::server().id());
    /// ```
    #[must_use]
    pub fn id(&self) -> ConnectionId {
        self.writer.connection()
    }

    /// This end's role.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Connection::server().role(), straumr_ws::Role::Server);
    /// assert_eq!(straumr_ws::Connection::try_client().unwrap().role(), straumr_ws::Role::Client);
    /// ```
    #[must_use]
    pub fn role(&self) -> Role {
        self.writer.role()
    }

    /// The closing-handshake state.
    ///
    /// # Examples
    ///
    /// See [`State`].
    #[must_use]
    pub fn state(&self) -> State {
        self.writer.session.phase.state()
    }

    /// Whether the connection is [`State::Open`]: neither end has sent a
    /// Close and it has not failed.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// assert!(conn.is_open());
    /// conn.close(straumr_ws::CloseCode::NORMAL).unwrap();
    /// assert!(!conn.is_open());
    /// ```
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.state() == State::Open
    }

    /// Whether a new data message would be accepted now: no Close was sent,
    /// the connection has not failed, and no fragmented message is being
    /// sent. After the peer's Close this end may still send until it echoes
    /// (the echo is automatic, so in practice the answer is then `false`).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// assert!(conn.can_send());
    /// conn.send_text_fragment("part", straumr_ws::frame::Finality::More).unwrap();
    /// assert!(!conn.can_send()); // finish the fragmented message first
    /// conn.send_text_fragment("", straumr_ws::frame::Finality::Last).unwrap();
    /// assert!(conn.can_send());
    /// ```
    #[must_use]
    pub fn can_send(&self) -> bool {
        self.writer.check_whole().is_ok()
    }

    /// Frees every buffer that holds no pending bytes: the input buffer when
    /// all input was read, the reassembly buffer when no message is in
    /// progress, the output when it was all written. An idle connection then
    /// holds no heap memory ([`memory_in_use`](Self::memory_in_use) is 0).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_binary(&[0; 100_000])?;
    /// conn.release_memory();
    /// assert!(conn.memory_in_use() >= 100_000); // still pending: kept
    /// let n = conn.output().len();
    /// conn.advance_output(n).unwrap();
    /// conn.release_memory();
    /// assert_eq!(conn.memory_in_use(), 0);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn release_memory(&mut self) {
        self.release_buffers();
        self.writer.release_masks();
    }

    /// A quiet read can release idle storage while keeping the client's mask
    /// batch. Throwing it away here would require a refill on the next send.
    pub fn release_buffers(&mut self) {
        if self.state() == State::Closed {
            // No subsequent poll can use an interrupted message or trailing input.
            self.reader.release_all();
        } else {
            self.reader.release_idle();
        }
        self.writer.release_idle();
    }

    /// Heap bytes held by this connection's buffers (capacities, not
    /// lengths).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// assert_eq!(conn.memory_in_use(), 0); // nothing allocated until used
    /// assert_eq!(conn.feed(&[0x89, 0x80, 0, 0, 0, 0]), 6);
    /// assert!(conn.memory_in_use() > 0);
    /// ```
    #[must_use]
    pub fn memory_in_use(&self) -> usize {
        self.reader.memory_in_use() + self.writer.memory_in_use()
    }

    /// Overwrites with zeros every buffered byte (input, reassembly,
    /// output, a pending Pong) and this side's unused masking keys, then fails the
    /// connection ([`State::Closed`], nothing more sent): for ejecting a
    /// connection whose messages may carry secrets. Buffers the connection
    /// freed or regrew earlier were zeroed first, so no earlier copy is
    /// left behind.
    ///
    /// The compiler cannot leave the writes out. It does not reach
    /// what left the connection: messages that were delivered as values, bytes lent to
    /// the caller and copied there, and what the transport, TLS or the system still hold.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Event, State};
    ///
    /// let mut conn = Connection::server();
    /// assert_eq!(conn.feed(&[0x82, 0x83, 0, 0, 0, 0, 7, 7, 7]), 9); // masked binary
    /// assert!(matches!(conn.poll(), Ok(Event::Binary(_))));
    /// conn.wipe();
    /// assert_eq!(conn.state(), State::Closed);
    /// assert!(conn.output().is_empty());
    /// assert!(matches!(conn.poll(), Ok(Event::Closed)));
    /// ```
    pub fn wipe(&mut self) {
        self.reader.data.allocation_failed = false;
        self.reader.wipe();
        self.writer.wipe();
    }

    /// The connection's counters.
    ///
    /// # Examples
    ///
    /// See [`Stats`].
    #[must_use]
    pub fn stats(&self) -> Stats {
        let r = &self.reader;
        let w = &self.writer;
        Stats {
            bytes_in: r.bytes_in,
            bytes_out: w.bytes_out(),
            frames_in: r.frames_in,
            messages_in: r.messages_in,
            messages_out: w.messages_out,
            pings_in: r.controls.pings_in,
            pongs_in: r.controls.pongs_in,
            closes_in: r.controls.closes_in,
        }
    }
}

#[cfg(test)]
mod tests;
