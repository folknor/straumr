//! The connection: frame parsing, reassembly, control frames, the closing
//! handshake, and the output queue.

mod lifecycle;
mod memory;
mod recv;
mod send;
mod timers;

use crate::frame::ControlPayload;
use crate::{CloseFrame, Limits, Message, Stats, WsError, keys::MaskGen, message::Hidden};
use core::fmt;
use lifecycle::ClosedBy;
pub(crate) use lifecycle::{Drain, GiveUp};
use recv::Reader;
pub use send::Sender;
use send::Writer;
pub(crate) use send::{AUTOMATIC, CONTROL_HEADROOM};
use timers::Clock;

/// Which end of the connection this is. Clients mask every frame they send
/// and refuse masked frames; servers do the opposite.
///
/// # Examples
///
/// ```
/// assert_eq!(straumr_ws::Connection::server().role(), straumr_ws::Role::Server);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The accepting end.
    Server,
    /// The connecting end.
    Client,
}

/// The closing-handshake state.
///
/// # Examples
///
/// ```
/// use straumr_ws::{CloseCode, Connection, State};
///
/// let mut conn = Connection::server();
/// assert_eq!(conn.state(), State::Open);
/// conn.close(CloseCode::GOING_AWAY, "restart").unwrap();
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
    Ping(&'a [u8]),
    /// A Pong.
    Pong(&'a [u8]),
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
    /// Also returns `None` for a manually constructed Ping or Pong over
    /// 125 bytes. The parser rejects those before emitting an event.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Message};
    ///
    /// let mut conn = Connection::server();
    /// assert_eq!(conn.feed(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']), 8);
    /// assert_eq!(conn.poll()?.to_message(), Some(Message::from("hi")));
    /// assert_eq!(conn.poll()?.to_message(), None); // NeedInput
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    #[must_use]
    pub fn to_message(&self) -> Option<Message> {
        // budget: max_message: a copy of a delivered message, or of a
        // control payload (125 bytes).
        Some(match self {
            Event::Text(text) => Message::Text((*text).into()),
            Event::Binary(data) => Message::Binary(data.to_vec()),
            Event::Ping(data) => Message::Ping(ControlPayload::new(data).ok()?),
            Event::Pong(data) => Message::Pong(ControlPayload::new(data).ok()?),
            Event::Close(frame) => owned_close(*frame),
            Event::NeedInput | Event::Closed => return None,
        })
    }
}

fn owned_close(frame: Option<CloseFrame<'_>>) -> Message {
    Message::Close(frame.map(Into::into))
}

#[derive(Debug)]
pub(crate) enum Polled<T> {
    Message(T),
    Close(Message),
    Discarded,
    NeedInput,
    Closed,
}

enum Endpoint {
    Server,
    Client(Masks),
}

enum Masks {
    Ready(MaskGen),
    Unavailable,
}

impl Endpoint {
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
///
/// Every RFC 6455 rule is enforced: masking direction, reserved bits and
/// opcodes, control-frame size and fragmentation, minimal length encoding,
/// fragmentation order, UTF-8 validity of text (checked incrementally, so a
/// bad byte fails the connection as soon as it arrives), and close codes.
/// A violation fails the connection with the matching close code (see
/// [`WsError::close_code`]).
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
/// let mut client = Connection::client_with_seed([42; 32]);
///
/// client.send_text("hello").unwrap();
/// let wire = client.output().to_vec();
/// client.advance_output(wire.len());
///
/// assert_eq!(server.feed(&wire), wire.len());
/// match server.poll().unwrap() {
///     Event::Text(text) => assert_eq!(text, "hello"),
///     other => panic!("{other:?}"),
/// }
/// ```
pub struct Connection {
    limits: Limits,
    reader: Reader,
    writer: Writer,
    clock: Clock,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("role", &self.writer.role())
            .field("state", &self.state())
            .field("buffered_input", &self.reader.buffered())
            .field("pending_output", &self.buffered_output())
            .field("limits", &self.limits)
            .finish()
    }
}

impl Connection {
    fn with_endpoint(endpoint: Endpoint) -> Self {
        Self {
            limits: Limits::new(),
            reader: Reader::default(),
            writer: Writer::new(endpoint),
            clock: Clock::default(),
        }
    }

    /// The server end of a connection whose opening handshake succeeded.
    ///
    /// # Examples
    ///
    /// ```
    /// let conn = straumr_ws::Connection::server();
    /// assert_eq!(conn.state(), straumr_ws::State::Open);
    /// ```
    #[must_use]
    pub fn server() -> Self {
        Self::with_endpoint(Endpoint::Server)
    }

    /// A client connection whose masking batches come from the caller's
    /// cryptographically secure source, including refills after idle release.
    pub fn try_client_with_entropy(
        fill: impl Fn(&mut [u8]) -> Result<(), WsError> + Send + Sync + 'static,
    ) -> Result<Self, WsError> {
        let masks = MaskGen::from_source(Some(std::sync::Arc::new(fill)))?;
        Ok(Self::with_endpoint(Endpoint::Client(Masks::Ready(masks))))
    }

    /// The client end, with masking keys derived from a seed drawn from the
    /// operating system's cryptographic random source.
    ///
    /// The OS source can fail (a sandbox that filters the system call). This
    /// constructor then fails closed: the connection is [`State::Closed`]
    /// and every send returns [`WsError::RandomUnavailable`]; it never
    /// falls back to a weaker source and never panics. Use
    /// [`try_client`](Self::try_client) to see the failure up front.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::client();
    /// conn.send_binary(b"x").unwrap();
    /// assert_eq!(conn.output()[1] & 0x80, 0x80); // masked
    /// ```
    #[must_use]
    pub fn client() -> Self {
        Self::try_client().unwrap_or_else(|_| {
            let mut conn = Self::with_endpoint(Endpoint::Client(Masks::Unavailable));
            conn.writer.phase.close(ClosedBy::Failed);
            conn
        })
    }

    /// The client end, with masking keys from the operating system's
    /// cryptographic random source, or an error when that source fails.
    ///
    /// # Errors
    ///
    /// [`WsError::RandomUnavailable`] when the OS random source cannot
    /// supply the first batch of masking keys.
    ///
    /// # Examples
    ///
    /// ```
    /// let conn = straumr_ws::Connection::try_client()?;
    /// assert_eq!(conn.role(), straumr_ws::Role::Client);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn try_client() -> Result<Self, WsError> {
        let masks = MaskGen::from_os().ok_or(WsError::RandomUnavailable)?;
        Ok(Self::with_endpoint(Endpoint::Client(Masks::Ready(masks))))
    }

    /// The client end, with masking keys derived from a 32-byte secret
    /// `seed` (for reproducible tests). The seed must be
    /// unpredictable to the peer: RFC 6455 section 5.3 requires that a
    /// peer cannot predict masking keys, so take it from a cryptographic
    /// random source, never from a clock, a counter, or a fixed value.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut a = straumr_ws::Connection::client_with_seed([7; 32]);
    /// let mut b = straumr_ws::Connection::client_with_seed([7; 32]);
    /// a.send_text("same").unwrap();
    /// b.send_text("same").unwrap();
    /// assert_eq!(a.output(), b.output());
    /// ```
    #[must_use]
    pub fn client_with_seed(seed: [u8; 32]) -> Self {
        Self::with_endpoint(Endpoint::Client(Masks::Ready(MaskGen::new(seed))))
    }

    /// Replaces the limits.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Limits, WsError};
    ///
    /// let mut conn = Connection::server().with_limits(Limits::new().with_max_frame(128));
    /// // A masked binary frame announcing 200 bytes.
    /// assert_eq!(conn.feed(&[0x82, 0xFE, 0x00, 0xC8, 1, 2, 3, 4]), 8);
    /// assert_eq!(conn.poll().unwrap_err(), WsError::FrameTooLarge);
    /// ```
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self.writer.set_limit(limits.max_output());
        self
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
        &self.limits
    }

    /// This end's role.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Connection::client_with_seed([0; 32]).role(), straumr_ws::Role::Client);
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
        self.writer.phase.state()
    }

    /// Whether the connection is [`State::Open`]: neither end has sent a
    /// Close and it has not failed.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// assert!(conn.is_open());
    /// conn.close(straumr_ws::CloseCode::NORMAL, "").unwrap();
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
    /// conn.send_text_fragment("part", false).unwrap();
    /// assert!(!conn.can_send()); // finish the fragmented message first
    /// conn.send_text_fragment("", true).unwrap();
    /// assert!(conn.can_send());
    /// ```
    #[must_use]
    pub fn can_send(&self) -> bool {
        self.is_open() && self.writer.sending.is_none()
    }

    /// [`release_memory`](Self::release_memory) between two reads of a
    /// connection that is otherwise in use: a client's batch of masking keys
    /// stays, since refilling it costs a system call per send.
    #[cfg(feature = "tokio")]
    pub(crate) fn release_buffers(&mut self) {
        self.release_idle_buffers();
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
    /// conn.advance_output(n);
    /// conn.release_memory();
    /// assert_eq!(conn.memory_in_use(), 0);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn release_memory(&mut self) {
        self.release_idle_buffers();
        self.writer.release_masks();
    }

    fn release_idle_buffers(&mut self) {
        if self.state() == State::Closed {
            // No subsequent poll can use an interrupted message or trailing input.
            self.reader.wipe();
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
    /// output, a pending Pong) and the masking-key seed, then fails the
    /// connection ([`State::Closed`], nothing more sent): for ejecting a
    /// connection whose messages may carry secrets. Buffers the connection
    /// freed or regrew earlier were zeroed first, so no earlier copy is
    /// left behind.
    ///
    /// The writes go through [`core::hint::black_box`] so they are not
    /// removed as dead stores. Rust documents `black_box` as best effort,
    /// so this is a strong hint, not a guarantee; a guaranteed wipe needs
    /// volatile writes, which need `unsafe`, which this crate forbids.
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
            pings_in: r.pings_in,
            pongs_in: r.pongs_in,
            closes_in: r.closes_in,
        }
    }
}

#[cfg(test)]
mod tests;
