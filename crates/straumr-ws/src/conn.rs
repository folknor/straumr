//! The connection: frame parsing, reassembly, control frames, the closing
//! handshake, and the output queue.

use core::{fmt, hint::black_box, num::NonZeroUsize, time::Duration};

use crate::{
    close::{CloseCode, CloseFrame},
    error::{CallRefusal, WsError},
    frame::{FrameHeader, MAX_CONTROL_PAYLOAD, MAX_HEADER_LEN, Opcode, apply_mask},
    keepalive::{Clock, ClockMillis, Keepalive, Millis, Tick, due},
    keys::MaskGen,
    limits::Limits,
    message::{Message, MessageKind, Received, Stats},
    prepared::PreparedMessage,
};

/// Smallest input allocation.
const INPUT_MIN: usize = 4096;
/// Data messages at least this long are moved out of the reader by
/// `poll_message`; shorter ones are copied, and their buffer reused.
const MOVE_MIN: usize = 4096;
/// Output already written beyond this is compacted away eagerly.
const OUT_COMPACT: usize = 64 * 1024;
/// The largest control frame: 2 header bytes, a 4-byte mask for a client, 125
/// bytes of payload.
pub(crate) const CONTROL_MAX: usize = 2 + 4 + MAX_CONTROL_PAYLOAD;
/// The most bytes of automatic frames that may follow the last frame the
/// caller queued: a Pong partly written, a keepalive Ping, and the latest
/// Pong. They are not counted against the caller's budget, so an item that
/// fits an empty queue fits whatever the connection queued by itself since.
const AUTOMATIC: usize = CONTROL_MAX + MAX_HEADER_LEN + CONTROL_MAX;
/// Output allowed above `max_output`: the automatic frames, then a Close, so
/// a full queue can still answer and close.
pub(crate) const CONTROL_HEADROOM: u64 = (AUTOMATIC + CONTROL_MAX) as u64;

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
#[derive(Debug)]
pub enum Event<'a> {
    /// A complete text message, validated as UTF-8.
    Text(&'a str),
    /// A complete binary message.
    Binary(&'a [u8]),
    /// A Ping. The Pong reply is already queued in the output.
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

impl Event<'_> {
    /// An owned copy of a message, control frame, or Close; `None` for
    /// [`NeedInput`](Event::NeedInput) and [`Closed`](Event::Closed).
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
            Event::Ping(data) => Message::Ping(data.to_vec()),
            Event::Pong(data) => Message::Pong(data.to_vec()),
            Event::Close(frame) => owned_close(*frame),
            Event::NeedInput | Event::Closed => return None,
        })
    }
}

fn owned_close(frame: Option<CloseFrame<'_>>) -> Message {
    Message::Close(frame.map(|f| (f.code, f.reason.into())))
}

#[derive(Debug)]
pub(crate) enum Polled<T> {
    Message(T),
    Close(Message),
    Discarded,
    NeedInput,
    Closed,
}

impl MessageKind {
    const fn opcode(self) -> Opcode {
        match self {
            Self::Text => Opcode::Text,
            Self::Binary => Opcode::Binary,
        }
    }
}

/// A data frame whose payload is being read.
#[derive(Clone, Copy, Debug)]
struct Streaming {
    kind: MessageKind,
    fin: bool,
    remaining: u64,
    mask: Option<[u8; 4]>,
    /// Position of the next payload byte within the masking key (0 to 3).
    phase: usize,
}

/// Where the last data event's bytes are, for `detach_message`.
#[derive(Clone, Copy, Debug)]
enum Lent {
    /// In the reassembly buffer.
    Reassembled(MessageKind),
    /// In the input buffer, at this range (single-frame fast path).
    Input(MessageKind, usize, usize),
}

/// Input side: buffer, frame in progress, message reassembly.
struct Reader {
    input: Vec<u8>,
    pos: usize,
    filled: usize,
    frame: Option<Streaming>,
    message: Option<MessageKind>,
    msg: Vec<u8>,
    /// A text message being reassembled: every byte in it was validated
    /// once, as it arrived, so delivering it needs no second pass.
    text: String,
    /// The start of a UTF-8 sequence cut at the end of the last chunk
    /// (at most 3 bytes), completed by the next one.
    carry: [u8; 4],
    carry_len: u8,
    delivered: bool,
    /// Input arrived since the last `on_time`.
    arrived: bool,
    lent: Option<Lent>,
    bytes_in: u64,
    frames_in: u64,
    messages_in: u64,
    pings_in: u64,
    pongs_in: u64,
    closes_in: u64,
}

impl Reader {
    fn spare(&mut self, cap: usize) -> &mut [u8] {
        if self.input.len() > cap {
            // Grown by `feed_all`: back to the input buffer once what is
            // unread fits it, and no more input until then.
            let unread = self.filled - self.pos;
            if unread > cap {
                return &mut [];
            }
            // budget: input_buffer
            let mut fresh = Vec::with_capacity(cap);
            fresh.extend_from_slice(self.input.get(self.pos..self.filled).unwrap_or(&[]));
            // budget: input_buffer: within the capacity just allocated
            fresh.resize(cap, 0);
            wipe_vec(&mut self.input);
            self.input = fresh;
            self.filled = unread;
            self.pos = 0;
            self.lent = None;
        }
        if self.filled == self.input.len() {
            let len = self.input.len();
            // Compacting copies the unread bytes, so it waits until half
            // the buffer is read, or until a full buffer holds too little
            // to parse: then input is needed and must fit. A full buffer
            // with more unread is parsed first, never copied per event.
            let unread = self.filled - self.pos;
            if self.pos > 0
                && (self.pos >= len / 2
                    || (len >= cap && unread <= CONTROL_MAX.max(MAX_HEADER_LEN)))
            {
                self.input.copy_within(self.pos..self.filled, 0);
                self.filled -= self.pos;
                self.pos = 0;
                // Bytes lent by the last event have moved.
                self.lent = None;
            } else if len < cap {
                let grown = len.saturating_mul(2).clamp(INPUT_MIN.min(cap), cap);
                // budget: input_buffer
                move_to(&mut self.input, Vec::with_capacity(grown));
                // budget: input_buffer: within the capacity just allocated
                self.input.resize(grown, 0);
            }
        }
        let filled = self.filled;
        self.input.get_mut(filled..).unwrap_or(&mut [])
    }

    /// Moves the unread input and then `rest` into a buffer that holds
    /// exactly them, past the input buffer's size (`feed_all`).
    fn hold(&mut self, rest: &[u8]) {
        let unread = self.input.get(self.pos..self.filled).unwrap_or(&[]);
        let size = unread.len().saturating_add(rest.len());
        // budget: caller: the slice passed to `feed_all`, held until read
        let mut fresh = Vec::with_capacity(size);
        fresh.extend_from_slice(unread);
        fresh.extend_from_slice(rest);
        wipe_vec(&mut self.input);
        self.input = fresh;
        self.filled = size;
        self.pos = 0;
        self.lent = None;
        self.arrived = true;
        self.bytes_in = self.bytes_in.saturating_add(rest.len() as u64);
    }

    /// Appends the unmasked bytes of a text message, validating each byte
    /// once. A sequence cut at the end of `chunk` waits in `carry` for the
    /// next chunk; it is checked as a prefix right away, so an invalid byte
    /// fails the moment it arrives. With `complete`, nothing follows, so a
    /// cut sequence is an error too.
    fn push_text(
        text: &mut String,
        carry: &mut [u8; 4],
        carry_len: &mut u8,
        chunk: &[u8],
        complete: bool,
    ) -> Result<(), WsError> {
        let mut rest = chunk;
        if *carry_len > 0 {
            let have = usize::from(*carry_len);
            let width = utf8_width(carry[0]);
            let take = width.saturating_sub(have).min(rest.len());
            let (head, tail) = rest.split_at(take);
            if let Some(dst) = carry.get_mut(have..have + take) {
                dst.copy_from_slice(head);
            }
            rest = tail;
            let have = have + take;
            let seq = carry.get(..have).unwrap_or(&[]);
            if have < width {
                *carry_len = u8::try_from(have).map_err(|_| WsError::InvalidUtf8)?;
                return match core::str::from_utf8(seq) {
                    Err(e) if e.error_len().is_none() && !complete => Ok(()),
                    _ => Err(WsError::InvalidUtf8),
                };
            }
            let c = core::str::from_utf8(seq).map_err(|_| WsError::InvalidUtf8)?;
            // budget: max_message: `grow_text` made the room first
            text.push_str(c);
            *carry_len = 0;
        }
        let cut = incomplete_tail(rest);
        let (body, tail) = rest.split_at(rest.len() - cut);
        let valid = core::str::from_utf8(body).map_err(|_| WsError::InvalidUtf8)?;
        text.push_str(valid);
        if cut > 0 {
            match core::str::from_utf8(tail) {
                Err(e) if e.error_len().is_none() && !complete => {}
                _ => return Err(WsError::InvalidUtf8),
            }
            if let Some(dst) = carry.get_mut(..cut) {
                dst.copy_from_slice(tail);
            }
            *carry_len = u8::try_from(cut).map_err(|_| WsError::InvalidUtf8)?;
        } else if complete && *carry_len > 0 {
            return Err(WsError::InvalidUtf8);
        }
        Ok(())
    }

    /// Bytes of the message in progress.
    fn message_len(&self) -> usize {
        self.msg.len() + self.text.len() + usize::from(self.carry_len)
    }

    /// Ends a text message's reassembly: its allocation goes back to `msg`
    /// for reuse (the smaller of the two is zeroed and freed).
    fn reclaim_text(&mut self) {
        if self.text.capacity() > 0 {
            let mut bytes = core::mem::take(&mut self.text).into_bytes();
            if bytes.capacity() > self.msg.capacity() {
                core::mem::swap(&mut bytes, &mut self.msg);
            }
            wipe_vec(&mut bytes);
            self.msg.clear();
        }
        self.carry_len = 0;
    }

    /// Whether a data message is partly received.
    fn in_message(&self) -> bool {
        self.message.is_some() || self.frame.is_some()
    }

    /// Whether input is held that is not yet a whole frame header or control
    /// frame (once everything parseable was polled).
    fn in_partial(&self) -> bool {
        self.pos < self.filled
    }
}

/// Zeroes all of `v`'s allocation, spare capacity included (bytes a
/// compaction or a `clear` left behind), then empties it.
fn wipe_vec(v: &mut Vec<u8>) {
    // Both writes compile to `memset`: this runs on every free of a buffer
    // that held message bytes, so a byte loop would cost as much as the
    // message's copy.
    v.fill(0);
    let cap = v.capacity();
    // budget: capacity: zeroes the spare capacity, never grows
    v.resize(cap, 0);
    let _ = black_box(&mut *v);
    v.clear();
}

/// Moves `v`'s bytes into `fresh`, which the caller allocated with room for
/// them, and zeroes `v`'s allocation before it is freed. Every buffer that
/// holds message bytes regrows through here (a `Vec` growing by itself
/// would free its old allocation as it is), so no earlier copy of a
/// message outlives [`Connection::wipe`].
fn move_to(v: &mut Vec<u8>, mut fresh: Vec<u8>) {
    // budget: capacity: the caller made `fresh` hold at least `v.len()`
    fresh.extend_from_slice(v);
    wipe_vec(v);
    *v = fresh;
}

/// Zeroes `v`'s allocation, then frees it.
fn free_vec(v: &mut Vec<u8>) {
    wipe_vec(v);
    drop(core::mem::take(v));
}

/// [`free_vec`] for a `String`.
fn free_text(text: &mut String) {
    let mut bytes = core::mem::take(text).into_bytes();
    wipe_vec(&mut bytes);
}

/// The length of the UTF-8 sequence that `lead` starts, or 0 when `lead`
/// cannot start one.
const fn utf8_width(lead: u8) -> usize {
    match lead {
        0x00..=0x7F => 1,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    }
}

/// How many bytes at the end of `bytes` begin a sequence that needs more
/// bytes than are there (0 to 3). Only the last three bytes are looked at,
/// so the cost is constant; whether they are valid is checked separately.
fn incomplete_tail(bytes: &[u8]) -> usize {
    let len = bytes.len();
    for back in 1..=len.min(3) {
        let b = bytes.get(len - back).copied().unwrap_or(0);
        if b & 0xC0 != 0x80 {
            return if utf8_width(b) > back { back } else { 0 };
        }
    }
    0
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

#[derive(Clone, Copy)]
enum InputEnd {
    Reading,
    Eof,
}

#[derive(Clone, Copy)]
enum TransportEnd {
    Draining(InputEnd),
    TimedOut,
    Broken,
}

/// What the transport has done with the engine's output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Drain {
    Pending,
    Drained,
    Abandoned,
}

/// Why the driver stopped looking for a Close.
#[derive(Clone, Copy, Debug)]
pub(crate) enum GiveUp {
    CloseTimeout,
    Transport,
}

#[derive(Clone, Copy)]
enum ClosedBy {
    PeerClose,
    Failed,
    Wiped,
}

#[derive(Clone, Copy)]
enum Phase {
    // EOF is recorded before polling because complete buffered frames still
    // take precedence over an unexpected EOF.
    Open(InputEnd),
    Closing(InputEnd),
    Closed {
        by: ClosedBy,
        transport: TransportEnd,
    },
}

impl Phase {
    fn state(self) -> State {
        match self {
            Self::Open(_) => State::Open,
            Self::Closing(_) => State::Closing,
            Self::Closed { .. } => State::Closed,
        }
    }

    fn eof(self) -> bool {
        matches!(
            self,
            Self::Open(InputEnd::Eof)
                | Self::Closing(InputEnd::Eof)
                | Self::Closed {
                    transport: TransportEnd::Draining(InputEnd::Eof),
                    ..
                }
        )
    }

    fn feed_eof(&mut self) {
        *self = match *self {
            Self::Open(_) => Self::Open(InputEnd::Eof),
            Self::Closing(_) => Self::Closing(InputEnd::Eof),
            Self::Closed {
                by,
                transport: TransportEnd::Draining(_),
            } => Self::Closed {
                by,
                transport: TransportEnd::Draining(InputEnd::Eof),
            },
            closed => closed,
        };
    }

    fn close(&mut self, by: ClosedBy) {
        let transport = match *self {
            Self::Open(input) | Self::Closing(input) => TransportEnd::Draining(input),
            Self::Closed { transport, .. } => transport,
        };
        *self = Self::Closed { by, transport };
    }
}

/// Output side and connection phase, shared with a split sender so it can
/// queue a Close while the reader lends an event.
struct Writer {
    endpoint: Endpoint,
    phase: Phase,
    out: Vec<u8>,
    out_pos: usize,
    /// Where the last automatic Pong starts in `out`, while it is the last
    /// frame queued and none of it has been written. Stores the offset plus one.
    pong_at: Option<NonZeroUsize>,
    /// Where the last frame the caller queued ends in `out`: what follows is
    /// automatic (Pongs, keepalive Pings).
    data_end: usize,
    sending: Option<MessageKind>,
    /// The pending-output budget, copied from the limits.
    max_output: u64,
    bytes_out: u64,
    messages_out: u64,
}

impl Writer {
    /// Bytes waiting for the transport, a pending automatic Pong included.
    fn pending(&self) -> usize {
        self.out.len() - self.out_pos
    }

    /// Unwritten bytes of automatic frames behind the caller's last one, in
    /// the first `len` bytes of `out`.
    fn automatic(&self, len: usize) -> usize {
        len.saturating_sub(self.data_end.max(self.out_pos))
    }

    /// The encoded size of `len` payload bytes in one frame from this end.
    fn frame_size(&self, len: usize) -> usize {
        let mask = if matches!(self.endpoint, Endpoint::Client(_)) {
            4
        } else {
            0
        };
        let ext = if len < 126 {
            0
        } else if len <= 0xFFFF {
            2
        } else {
            8
        };
        2 + ext + mask + len
    }

    /// The encoded size of `len` bytes split into frames of at most `max`.
    fn message_size(&self, len: usize, max: usize) -> usize {
        if len <= max {
            return self.frame_size(len);
        }
        let full = len / max;
        let rest = len % max;
        let mut size = self.frame_size(max).saturating_mul(full);
        if rest > 0 {
            size = size.saturating_add(self.frame_size(rest));
        }
        size
    }

    fn check_data_room(&self, extra: usize) -> Result<(), WsError> {
        let counted = self.pending() - self.automatic(self.out.len());
        if (counted as u64).saturating_add(extra as u64) <= self.max_output {
            Ok(())
        } else {
            Err(WsError::OutputFull)
        }
    }

    fn send_message(
        &mut self,
        limits: &Limits,
        kind: MessageKind,
        data: &[u8],
    ) -> Result<(), WsError> {
        self.check_can_send()?;
        if let Some(kind) = self.sending {
            return Err(WsError::Refused(CallRefusal::FragmentInProgress { kind }));
        }
        self.write_fragments(limits, kind.opcode(), data, true)?;
        self.messages_out = self.messages_out.saturating_add(1);
        Ok(())
    }

    /// Writes `data` as one or more frames of at most `send_frame` bytes;
    /// the first uses `first`, the rest are continuations; `fin` marks the
    /// last. Refused whole, with nothing written, if it does not fit.
    fn write_fragments(
        &mut self,
        limits: &Limits,
        first: Opcode,
        data: &[u8],
        fin: bool,
    ) -> Result<(), WsError> {
        let max = usize::try_from(limits.send_frame())
            .unwrap_or(usize::MAX)
            .max(1);
        if data.len() <= max {
            // The common case, one frame. While the queue is well under the
            // budget, the largest header cannot make it overflow, so the
            // exact frame size is only worked out near the limit.
            let worst = (self.pending() as u64)
                .saturating_add(data.len() as u64)
                .saturating_add(crate::frame::MAX_HEADER_LEN as u64);
            if worst > self.max_output {
                self.check_data_room(self.frame_size(data.len()))?;
            }
            return self.frame(first, fin, data);
        }
        self.check_data_room(self.message_size(data.len(), max))?;
        let count = data.len().div_ceil(max);
        let before = self.out.len();
        self.pong_at = None;
        for (i, piece) in data.chunks(max).enumerate() {
            let opcode = if i == 0 { first } else { Opcode::Continuation };
            if let Err(e) = self.raw_frame(opcode, fin && i + 1 == count, piece) {
                // Only a failed key refill gets here: take back the frames
                // already written, so the refused send changes nothing.
                self.out.truncate(before);
                return Err(e);
            }
        }
        self.data_end = self.out.len();
        Ok(())
    }

    fn send_fragment(
        &mut self,
        limits: &Limits,
        kind: MessageKind,
        data: &[u8],
        fin: bool,
    ) -> Result<(), WsError> {
        self.check_can_send()?;
        let opcode = match self.sending {
            None => kind.opcode(),
            Some(k) if k == kind => Opcode::Continuation,
            Some(_) => {
                return Err(WsError::Refused(CallRefusal::OtherKindInProgress));
            }
        };
        self.write_fragments(limits, opcode, data, fin)?;
        self.sending = if fin { None } else { Some(kind) };
        if fin {
            self.messages_out = self.messages_out.saturating_add(1);
        }
        Ok(())
    }

    fn send_control(&mut self, opcode: Opcode, payload: &[u8]) -> Result<(), WsError> {
        self.check_can_send()?;
        if payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(WsError::Refused(CallRefusal::ControlTooLong));
        }
        self.check_data_room(self.frame_size(payload.len()))?;
        self.frame(opcode, true, payload)
    }

    /// Queues the keepalive's Ping, if there is room for it in the budget and
    /// among the automatic frames.
    fn queue_ping(&mut self, payload: &[u8]) -> bool {
        let size = self.frame_size(payload.len());
        let total = (self.pending() as u64).saturating_add(size as u64);
        if self.check_can_send().is_err()
            || total > self.max_output
            || self.automatic(self.out.len()) + size > AUTOMATIC
        {
            return false;
        }
        // A Pong in front of it stays.
        self.pong_at = None;
        self.raw_frame(Opcode::Ping, true, payload).is_ok()
    }

    fn close(&mut self, code: Option<CloseCode>, reason: &str) -> Result<(), WsError> {
        self.check_can_send()?;
        if let Some(code) = code {
            if !code.is_sendable() {
                return Err(WsError::Refused(CallRefusal::CloseCodeNotSendable));
            }
        } else if !reason.is_empty() {
            return Err(WsError::Refused(CallRefusal::ReasonWithoutCode));
        }
        if reason.len() > 123 {
            return Err(WsError::Refused(CallRefusal::ReasonTooLong));
        }
        self.queue_close(code, reason)?;
        if let Phase::Open(input) = self.phase {
            self.phase = Phase::Closing(input);
        }
        Ok(())
    }

    fn send_prepared(&mut self, message: &PreparedMessage) -> Result<(), WsError> {
        if self.endpoint.role() == Role::Client {
            return Err(WsError::Refused(CallRefusal::ClientCannotSendPrepared));
        }
        self.check_can_send()?;
        if let Some(kind) = self.sending {
            return Err(WsError::Refused(CallRefusal::FragmentInProgress { kind }));
        }
        let frames = message.as_bytes();
        self.check_data_room(frames.len())?;
        self.pong_at = None;
        self.make_room(frames.len());
        // budget: max_output: `check_data_room` above
        self.out.extend_from_slice(frames);
        self.data_end = self.out.len();
        self.messages_out = self.messages_out.saturating_add(1);
        Ok(())
    }

    /// Zeroes everything this writer holds that the peer did not see.
    fn wipe(&mut self) {
        wipe_vec(&mut self.out);
        self.out_pos = 0;
        self.data_end = 0;
        self.pong_at = None;
        if let Endpoint::Client(Masks::Ready(masks)) = &mut self.endpoint {
            masks.wipe();
        }
        self.phase.close(ClosedBy::Wiped);
    }

    fn frame(&mut self, opcode: Opcode, fin: bool, payload: &[u8]) -> Result<(), WsError> {
        // Anything queued behind the Pong pins it in place.
        self.pong_at = None;
        self.raw_frame(opcode, fin, payload)?;
        self.data_end = self.out.len();
        Ok(())
    }

    /// Appends one frame. Every caller passes a valid opcode and a control
    /// payload already checked to be at most 125 bytes, so the header is
    /// written directly: this is the send hot path.
    fn raw_frame(&mut self, opcode: Opcode, fin: bool, payload: &[u8]) -> Result<(), WsError> {
        // A client without a key source never sends: an unmasked client
        // frame is a protocol error, and a predictable key defeats masking.
        let key = match &mut self.endpoint {
            Endpoint::Client(Masks::Ready(m)) => {
                Some(m.next_key().ok_or(WsError::RandomUnavailable)?)
            }
            Endpoint::Client(Masks::Unavailable) => return Err(WsError::RandomUnavailable),
            Endpoint::Server => None,
        };
        let len = payload.len();
        let mut header = [0u8; crate::frame::MAX_HEADER_LEN];
        header[0] = (u8::from(fin) << 7) | opcode.as_u8();
        let mask_bit = if key.is_some() { 0x80 } else { 0 };
        let mut n = 2;
        if len < 126 {
            header[1] = mask_bit | u8::try_from(len).map_err(|_| WsError::FrameTooLarge)?;
        } else if let Ok(short) = u16::try_from(len) {
            header[1] = mask_bit | 126;
            header[2..4].copy_from_slice(&short.to_be_bytes());
            n = 4;
        } else {
            header[1] = mask_bit | 127;
            header[2..10].copy_from_slice(&(len as u64).to_be_bytes());
            n = 10;
        }
        if let Some(k) = key {
            header[n..n + 4].copy_from_slice(&k);
            n += 4;
        }
        // One capacity check for the whole frame, not one per append.
        self.make_room(n + len);
        // budget: max_output: every caller checked the frame against it,
        // plus `CONTROL_HEADROOM` for the automatic Pong and Close.
        self.out.extend_from_slice(header.get(..n).unwrap_or(&[]));
        let start = self.out.len();
        self.out.extend_from_slice(payload);
        if let (Some(k), Some(body)) = (key, self.out.get_mut(start..)) {
            apply_mask(body, k, 0);
        }
        Ok(())
    }

    /// Makes room for `n` more output bytes, doubling as `Vec` does, through
    /// [`move_to`] so the old allocation is zeroed before it is freed. Once
    /// the next doubling would pass the budget (with the headroom and the
    /// bytes already written) it goes straight there, so the old buffer,
    /// held until it is copied and zeroed, is at most half of it.
    fn make_room(&mut self, n: usize) {
        if self.out.capacity() - self.out.len() < n {
            let wanted = self.out.len().saturating_add(n);
            let limit = usize::try_from(self.max_output.saturating_add(CONTROL_HEADROOM))
                .unwrap_or(usize::MAX)
                .saturating_add(self.out_pos);
            let mut target = self.out.capacity().saturating_mul(2).max(wanted);
            if target.saturating_mul(2) > limit {
                target = limit;
            }
            let target = target.max(wanted);
            // budget: max_output: every caller checked what it adds against
            // it, plus `CONTROL_HEADROOM` for the automatic Pong and Close.
            move_to(&mut self.out, Vec::with_capacity(target));
        }
    }

    /// Queues the automatic Pong for a received Ping.
    fn queue_pong(&mut self, payload: &[u8]) {
        // An earlier automatic Pong that is still last in the queue and
        // unwritten is replaced, not followed. RFC 6455 section 5.5.3
        // allows answering only the latest Ping, and it keeps a peer that
        // pings but never reads from growing the queue without bound.
        let start = self
            .pong_at
            .map(|offset| offset.get() - 1)
            .filter(|&start| start >= self.out_pos)
            .unwrap_or(self.out.len());
        let size = self.frame_size(payload.len());
        let total = (start - self.out_pos + size) as u64;
        // A queue full to its headroom means the peer is not reading: the
        // Pong is dropped (a later Ping is answered).
        if self.automatic(start) + size > AUTOMATIC
            || total > self.max_output.saturating_add(AUTOMATIC as u64)
        {
            straumr_diagnostics::report!(straumr_diagnostics::Event::WsPongSuppressed);
            return;
        }
        self.out.truncate(start);
        self.pong_at = None;
        // A Pong of at most 125 bytes always encodes; the result can only
        // be `Ok`, or `RandomUnavailable` for a client that cannot send.
        if self.raw_frame(Opcode::Pong, true, payload).is_ok() {
            self.pong_at = NonZeroUsize::new(start + 1);
        }
    }

    fn queue_close(&mut self, code: Option<CloseCode>, reason: &str) -> Result<(), WsError> {
        let mut payload = [0u8; MAX_CONTROL_PAYLOAD];
        let len = match code {
            Some(c) => {
                payload[..2].copy_from_slice(&c.as_u16().to_be_bytes());
                let n = reason.len().min(123);
                payload[2..2 + n].copy_from_slice(&reason.as_bytes()[..n]);
                2 + n
            }
            None => 0,
        };
        self.frame(Opcode::Close, true, &payload[..len])?;
        Ok(())
    }

    /// Fails the connection (RFC 6455 section 7.1.7): queue a Close with the
    /// error's code unless one was sent or the transport is already gone.
    fn fail(&mut self, e: WsError) -> WsError {
        // Writing a two-byte Close cannot fail; any error would only repeat
        // the failure being reported.
        if let Some(code) = e.close_code()
            && code != CloseCode::ABNORMAL
            && matches!(self.phase, Phase::Open(_))
            && self.queue_close(Some(code), "").is_err()
        {
            self.out.clear();
            self.out_pos = 0;
            self.data_end = 0;
            self.pong_at = None;
        }
        self.phase.close(ClosedBy::Failed);
        e
    }

    fn check_can_send(&self) -> Result<(), WsError> {
        if matches!(self.endpoint, Endpoint::Client(Masks::Unavailable)) {
            return Err(WsError::RandomUnavailable);
        }
        match self.phase {
            Phase::Open(_) => Ok(()),
            Phase::Closing(_)
            | Phase::Closed {
                by: ClosedBy::PeerClose,
                ..
            } => Err(WsError::Refused(CallRefusal::CloseAlreadySent)),
            Phase::Closed { .. } => Err(WsError::Refused(CallRefusal::ConnectionFailed)),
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
/// Automatic replies do not accumulate on their own: a Pong waits until the
/// next [`output`](Self::output) or send, and one still unwritten at the end
/// of the queue is replaced by the next (answering only the most recent
/// Ping, as RFC 6455 section 5.5.3 allows); at most one Close is ever
/// queued.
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
            .field("role", &self.writer.endpoint.role())
            .field("state", &self.state())
            .field("buffered_input", &(self.reader.filled - self.reader.pos))
            .field(
                "pending_output",
                &(self.writer.out.len() - self.writer.out_pos),
            )
            .field("limits", &self.limits)
            .finish()
    }
}

impl Connection {
    fn with_endpoint(endpoint: Endpoint) -> Self {
        Self {
            limits: Limits::new(),
            reader: Reader {
                input: Vec::new(),
                pos: 0,
                filled: 0,
                frame: None,
                message: None,
                msg: Vec::new(),
                text: String::new(),
                carry: [0; 4],
                carry_len: 0,
                delivered: false,
                arrived: false,
                lent: None,
                bytes_in: 0,
                frames_in: 0,
                messages_in: 0,
                pings_in: 0,
                pongs_in: 0,
                closes_in: 0,
            },
            writer: Writer {
                endpoint,
                phase: Phase::Open(InputEnd::Reading),
                out: Vec::new(),
                out_pos: 0,
                pong_at: None,
                data_end: 0,
                sending: None,
                max_output: Limits::DEFAULT_MAX_OUTPUT,
                bytes_out: 0,
                messages_out: 0,
            },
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
        self.writer.max_output = limits.max_output();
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
        self.writer.endpoint.role()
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
        matches!(self.writer.phase, Phase::Open(_)) && self.writer.sending.is_none()
    }

    /// Copies as much of `bytes` into the input buffer as fits (at most
    /// [`Limits::input_buffer`] bytes are buffered) and returns how many
    /// were taken. Poll, then feed the rest: bytes past the count are not
    /// buffered, and dropping them loses them. To hand over a whole slice
    /// at once, use [`feed_all`](Self::feed_all).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// assert_eq!(conn.feed(&[0x81]), 1);
    /// ```
    ///
    /// A read of any size, fed in a loop with polls between:
    ///
    /// ```
    /// use straumr_ws::{Connection, Event};
    ///
    /// // Two masked messages, 70 KiB in one read: more than the input
    /// // buffer (64 KiB) takes at once.
    /// let mut read = vec![0x82, 0xFF, 0, 0, 0, 0, 0, 1, 0x18, 0, 0, 0, 0, 0];
    /// read.resize(read.len() + 70 * 1024, 7); // 70 KiB of payload
    /// read.extend_from_slice(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']);
    ///
    /// let mut conn = Connection::server();
    /// let mut messages = 0;
    /// let mut rest = &read[..];
    /// while !rest.is_empty() {
    ///     let n = conn.feed(rest);
    ///     rest = &rest[n..];
    ///     loop {
    ///         match conn.poll()? {
    ///             Event::Text(_) | Event::Binary(_) => messages += 1,
    ///             Event::NeedInput => break,
    ///             _ => {}
    ///         }
    ///     }
    /// }
    /// assert_eq!(messages, 2);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    #[must_use = "bytes beyond the returned count were not taken"]
    pub fn feed(&mut self, mut bytes: &[u8]) -> usize {
        let mut taken = 0;
        let cap = self.limits.input_buffer();
        while !bytes.is_empty() {
            let spare = self.reader.spare(cap);
            if spare.is_empty() {
                break;
            }
            let n = spare.len().min(bytes.len());
            spare[..n].copy_from_slice(&bytes[..n]);
            self.reader.filled += n;
            taken += n;
            bytes = &bytes[n..];
        }
        if taken > 0 {
            self.reader.arrived = true;
            self.reader.bytes_in = self.reader.bytes_in.saturating_add(taken as u64);
            // `detach_message` gives nothing once input was fed.
            self.reader.lent = None;
        }
        taken
    }

    /// Takes all of `bytes`, however many: the simple way to hand over a
    /// read. What does not fit the input buffer is held in a buffer grown
    /// to fit it, which goes back to [`Limits::input_buffer`] once it is
    /// read. Poll until [`Event::NeedInput`] before the next read.
    ///
    /// The growth is what the caller hands over, never what the peer
    /// claims; for a hard bound on input memory, read at most
    /// `input_buffer` bytes per read, or use [`feed`](Self::feed), which
    /// takes only what fits. Once a Close was received or the connection
    /// failed, nothing more is read, and the bytes are dropped.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Event};
    ///
    /// // Two masked messages in one 70 KiB read: more than the input
    /// // buffer (64 KiB).
    /// let mut read = vec![0x82, 0xFF, 0, 0, 0, 0, 0, 1, 0x18, 0, 0, 0, 0, 0];
    /// read.resize(read.len() + 70 * 1024, 7); // 70 KiB of payload
    /// read.extend_from_slice(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']);
    ///
    /// let mut conn = Connection::server();
    /// conn.feed_all(&read);
    /// let mut messages = 0;
    /// loop {
    ///     match conn.poll()? {
    ///         Event::Text(_) | Event::Binary(_) => messages += 1,
    ///         Event::NeedInput => break,
    ///         _ => {}
    ///     }
    /// }
    /// assert_eq!(messages, 2);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn feed_all(&mut self, bytes: &[u8]) {
        if self.state() == State::Closed {
            return;
        }
        let taken = self.feed(bytes);
        if let Some(rest) = bytes.get(taken..).filter(|r| !r.is_empty()) {
            self.reader.hold(rest);
        }
    }

    /// Spare space at the end of the input buffer, for reading from a
    /// socket without an intermediate copy; follow with
    /// [`commit`](Self::commit). Never empty while the connection is waiting
    /// for input.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// let frame = [0x89, 0x80, 0, 0, 0, 0]; // masked empty Ping
    /// conn.read_buf()[..6].copy_from_slice(&frame);
    /// conn.commit(6);
    /// assert!(matches!(conn.poll().unwrap(), straumr_ws::Event::Ping(b"")));
    /// ```
    pub fn read_buf(&mut self) -> &mut [u8] {
        self.reader.spare(self.limits.input_buffer())
    }

    /// Records that `n` bytes were written into [`read_buf`](Self::read_buf).
    ///
    /// # Examples
    ///
    /// See [`read_buf`](Self::read_buf).
    pub fn commit(&mut self, n: usize) {
        let before = self.reader.filled;
        self.reader.filled = before.saturating_add(n).min(self.reader.input.len());
        let added = self.reader.filled - before;
        if added > 0 {
            self.reader.arrived = true;
            self.reader.bytes_in = self.reader.bytes_in.saturating_add(added as u64);
            self.reader.lent = None;
        }
    }

    /// Records that the transport closed. Before the closing handshake
    /// completed this is [`WsError::UnexpectedEof`] (close code 1006).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.feed_eof();
    /// assert_eq!(conn.poll().unwrap_err(), straumr_ws::WsError::UnexpectedEof);
    /// ```
    pub fn feed_eof(&mut self) {
        self.writer.phase.feed_eof();
    }

    /// Advances the parser and reports the next message, control frame, or
    /// what it needs.
    ///
    /// # Errors
    ///
    /// A protocol violation fails the connection: a Close frame with the
    /// error's [`close_code`](WsError::close_code) is queued in the output,
    /// the error is returned once, and later polls report
    /// [`Event::Closed`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, Connection, WsError};
    ///
    /// let mut conn = Connection::server();
    /// // Masked text frame whose payload is the invalid byte 0xFF.
    /// assert_eq!(conn.feed(&[0x81, 0x81, 0, 0, 0, 0, 0xFF]), 7);
    /// assert_eq!(conn.poll().unwrap_err(), WsError::InvalidUtf8);
    /// // The Close frame with code 1007 is ready to send.
    /// assert_eq!(conn.output(), [0x88, 0x02, 0x03, 0xEF]);
    /// ```
    pub fn poll(&mut self) -> Result<Event<'_>, WsError> {
        poll_inner(&mut self.reader, &mut self.writer, &self.limits)
    }

    /// As [`poll`](Self::poll), also returning a [`Sender`] that borrows
    /// only the output side, so a handler can reply while it still holds
    /// the message.
    ///
    /// # Errors
    ///
    /// As [`poll`](Self::poll).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Event};
    ///
    /// let mut conn = Connection::server();
    /// assert_eq!(conn.feed(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']), 8); // masked "hi"
    /// let (event, mut sender) = conn.poll_split()?;
    /// if let Event::Text(text) = event {
    ///     sender.send_text(text)?; // no copy of the message needed
    /// }
    /// assert_eq!(conn.output(), [0x81, 0x02, b'h', b'i']);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn poll_split(&mut self) -> Result<(Event<'_>, Sender<'_>), WsError> {
        let Self {
            reader,
            writer,
            limits,
            ..
        } = self;
        let event = poll_inner(reader, writer, limits)?;
        Ok((event, Sender { writer, limits }))
    }
}

/// What a frame still claims after the bytes being added: `ahead` more
/// payload bytes, and whether it is the message's final frame; `floor` is
/// the input buffer's size, room a claim may take before more has arrived.
#[derive(Clone, Copy)]
struct Claim {
    ahead: usize,
    last: bool,
    floor: usize,
}

/// How far ahead of the bytes that arrived a claim may reserve: eight
/// times them (or the input buffer, when more). A 1 MiB frame then regrows
/// once, from 64 KiB, instead of doubling up from the first read.
const AHEAD_FACTOR: usize = 8;

/// Makes room for `need` more bytes in a reassembly buffer (see [`room`]).
fn grow(msg: &mut Vec<u8>, need: usize, max_message: u64, claim: Claim) -> Result<(), WsError> {
    let len = msg.len();
    if msg.capacity() - len >= need {
        return Ok(());
    }
    let fresh = room(msg.capacity(), len, need, max_message, claim)?;
    move_to(msg, fresh);
    Ok(())
}

/// [`grow`] for a text message's `String`.
fn grow_text(
    text: &mut String,
    need: usize,
    max_message: u64,
    claim: Claim,
) -> Result<(), WsError> {
    let len = text.len();
    if text.capacity() - len >= need {
        return Ok(());
    }
    // The new allocation is empty, so the conversion checks nothing.
    let mut fresh = String::from_utf8(room(text.capacity(), len, need, max_message, claim)?)
        .unwrap_or_default();
    // budget: capacity: `room` made it hold at least `text.len()`
    fresh.push_str(text);
    free_text(text);
    *text = fresh;
    Ok(())
}

/// A new, empty reassembly allocation for a buffer of `capacity` holding
/// `len` bytes that needs `need` more. It doubles, and toward what the
/// frame claims it grows to [`AHEAD_FACTOR`] times what will have arrived,
/// or the input buffer's size when that is more: the buffer stays a
/// multiple of the bytes the peer sent, never the claim alone (a header
/// with no payload reserves nothing). It never passes the end
/// of a final frame, nor the message budget (the budget was checked against
/// the header, so `len + need` fits it), so a message's buffer holds at
/// most `max_message` bytes. Once the next doubling would pass the budget
/// it goes straight there, so the old buffer, held until it is copied and
/// zeroed, is at most half the budget. Allocation failure fails the
/// connection (1011) instead of aborting the process; the exact size is
/// tried before giving up.
fn room(
    capacity: usize,
    len: usize,
    need: usize,
    max_message: u64,
    claim: Claim,
) -> Result<Vec<u8>, WsError> {
    let budget = usize::try_from(max_message).unwrap_or(usize::MAX);
    let wanted = len.saturating_add(need);
    let claimed = wanted.saturating_add(claim.ahead);
    let ahead = wanted
        .saturating_mul(AHEAD_FACTOR)
        .max(claim.floor)
        .min(claimed);
    let mut target = capacity.saturating_mul(2).max(ahead);
    if target.saturating_mul(2) > budget {
        target = budget;
    }
    if claim.last {
        target = target.min(claimed);
    }
    let target = target.max(wanted);
    let mut fresh = Vec::new();
    // budget: max_message
    if fresh.try_reserve_exact(target).is_err() {
        fresh
            .try_reserve_exact(wanted)
            .map_err(|_| WsError::AllocationFailed)?;
    }
    Ok(fresh)
}

/// The receive state machine, over the two halves so that a [`Sender`] can
/// borrow the writer while the event borrows the reader.
fn poll_inner<'r>(
    reader: &'r mut Reader,
    writer: &mut Writer,
    limits: &Limits,
) -> Result<Event<'r>, WsError> {
    reader.lent = None;
    if reader.delivered {
        reader.delivered = false;
        reader.reclaim_text();
        if reader.msg.capacity() > limits.retain() {
            free_vec(&mut reader.msg);
        } else {
            reader.msg.clear();
        }
    }
    if reader.pos == reader.filled {
        // Nothing buffered: start the next read at the front, so the buffer
        // never needs compacting. (The input buffer is bounded by its own
        // limit and kept for the next read; `release_memory` frees it.)
        reader.pos = 0;
        reader.filled = 0;
    }
    if writer.phase.state() == State::Closed {
        return Ok(Event::Closed);
    }
    {
        loop {
            if let Some(mut f) = reader.frame.take() {
                let avail = reader.filled - reader.pos;
                if f.remaining > 0 && avail == 0 {
                    reader.frame = Some(f);
                    if writer.phase.eof() {
                        return Err(writer.fail(WsError::UnexpectedEof));
                    }
                    return Ok(Event::NeedInput);
                }
                let n = usize::try_from(f.remaining)
                    .unwrap_or(usize::MAX)
                    .min(avail);
                let start = reader.pos;
                f.remaining -= n as u64;
                let complete = f.remaining == 0 && f.fin;
                if let Some(chunk) = reader.input.get_mut(start..start + n) {
                    if let Some(key) = f.mask {
                        apply_mask(chunk, key, f.phase);
                    }
                    match f.kind {
                        MessageKind::Binary => {
                            let claim = Claim {
                                ahead: usize::try_from(f.remaining).unwrap_or(usize::MAX),
                                last: f.fin,
                                floor: limits.input_buffer(),
                            };
                            let max = limits.max_message();
                            if let Err(e) = grow(&mut reader.msg, chunk.len(), max, claim) {
                                return Err(writer.fail(e));
                            }
                            // budget: max_message: `grow` made the room first
                            reader.msg.extend_from_slice(chunk);
                        }
                        MessageKind::Text => {
                            let need = chunk.len() + usize::from(reader.carry_len);
                            let claim = Claim {
                                ahead: usize::try_from(f.remaining).unwrap_or(usize::MAX),
                                last: f.fin,
                                floor: limits.input_buffer(),
                            };
                            let max = limits.max_message();
                            let grown = grow_text(&mut reader.text, need, max, claim);
                            if let Err(e) = grown {
                                return Err(writer.fail(e));
                            }
                            let chunk = reader.input.get(start..start + n).unwrap_or(&[]);
                            let pushed = Reader::push_text(
                                &mut reader.text,
                                &mut reader.carry,
                                &mut reader.carry_len,
                                chunk,
                                complete,
                            );
                            if let Err(e) = pushed {
                                return Err(writer.fail(e));
                            }
                        }
                    }
                }
                reader.pos += n;
                f.phase = (f.phase + n) % 4;
                if f.remaining > 0 {
                    reader.frame = Some(f);
                    continue;
                }
                if !f.fin {
                    continue;
                }
                reader.message = None;
                reader.delivered = true;
                reader.messages_in = reader.messages_in.saturating_add(1);
                reader.lent = Some(Lent::Reassembled(f.kind));
                return Ok(match f.kind {
                    MessageKind::Text => Event::Text(&reader.text),
                    MessageKind::Binary => Event::Binary(&reader.msg),
                });
            }

            let unread = reader.input.get(reader.pos..reader.filled).unwrap_or(&[]);
            let (header, header_len) = match FrameHeader::decode(unread) {
                Ok(Some(h)) => h,
                Ok(None) if writer.phase.eof() => return Err(writer.fail(WsError::UnexpectedEof)),
                Ok(None) => return Ok(Event::NeedInput),
                Err(e) => return Err(writer.fail(e)),
            };
            // No extension is ever negotiated, so every reserved bit is an
            // error: a compressed frame is refused from its header.
            if header.rsv != 0 {
                return Err(writer.fail(WsError::ReservedBits));
            }
            match (writer.endpoint.role(), header.mask) {
                (Role::Server, None) => return Err(writer.fail(WsError::UnmaskedFrame)),
                (Role::Client, Some(_)) => return Err(writer.fail(WsError::MaskedFrame)),
                _ => {}
            }
            if header.payload_len > limits.max_frame() {
                return Err(writer.fail(WsError::FrameTooLarge));
            }
            let available = unread.len() - header_len;

            if header.opcode.is_control() {
                // At most 125 bytes: wait until the whole frame is here.
                let len = usize::try_from(header.payload_len)
                    .map_err(|_| writer.fail(WsError::FrameTooLarge))?;
                if available < len {
                    if writer.phase.eof() {
                        return Err(writer.fail(WsError::UnexpectedEof));
                    }
                    return Ok(Event::NeedInput);
                }
                // Counted once whole: the header is decoded again on every
                // poll until the payload is here.
                reader.frames_in = reader.frames_in.saturating_add(1);
                let start = reader.pos + header_len;
                reader.pos = start + len;
                let payload = reader.input.get_mut(start..start + len).unwrap_or(&mut []);
                if let Some(key) = header.mask {
                    apply_mask(payload, key, 0);
                }
                let payload = reader.input.get(start..start + len).unwrap_or(&[]);
                match header.opcode {
                    Opcode::Ping => {
                        reader.pings_in = reader.pings_in.saturating_add(1);
                        if matches!(writer.phase, Phase::Open(_)) {
                            writer.queue_pong(payload);
                        }
                        return Ok(Event::Ping(payload));
                    }
                    Opcode::Pong => {
                        reader.pongs_in = reader.pongs_in.saturating_add(1);
                        return Ok(Event::Pong(payload));
                    }
                    _ => {
                        reader.closes_in = reader.closes_in.saturating_add(1);
                        let frame = match parse_close(payload) {
                            Ok(frame) => frame,
                            Err(e) => return Err(writer.fail(e)),
                        };
                        if matches!(writer.phase, Phase::Open(_)) {
                            let echo = writer.queue_close(frame.map(|f| f.code), "");
                            if let Err(e) = echo {
                                return Err(writer.fail(e));
                            }
                        }
                        writer.phase.close(ClosedBy::PeerClose);
                        return Ok(Event::Close(frame));
                    }
                }
            }

            reader.frames_in = reader.frames_in.saturating_add(1);
            let kind = match (header.opcode, reader.message) {
                (Opcode::Continuation, Some(kind)) => kind,
                (Opcode::Continuation, None) => {
                    return Err(writer.fail(WsError::UnexpectedContinuation));
                }
                (_, Some(_)) => return Err(writer.fail(WsError::ExpectedContinuation)),
                (Opcode::Text, None) => MessageKind::Text,
                (_, None) => MessageKind::Binary,
            };
            let total = (reader.message_len() as u64).saturating_add(header.payload_len);
            if total > limits.max_message() {
                return Err(writer.fail(WsError::MessageTooLarge));
            }

            if header.opcode != Opcode::Continuation
                && header.fin
                && available as u64 >= header.payload_len
            {
                // The whole single-frame message is buffered: unmask it in
                // place and hand out a slice of the input, no copy.
                let start = reader.pos + header_len;
                let len = usize::try_from(header.payload_len)
                    .map_err(|_| writer.fail(WsError::FrameTooLarge))?;
                let end = start + len;
                reader.pos = end;
                let payload = reader.input.get_mut(start..end).unwrap_or(&mut []);
                if let Some(key) = header.mask {
                    apply_mask(payload, key, 0);
                }
                let payload = reader.input.get(start..end).unwrap_or(&[]);
                // Validated once; counted and lent (for `detach_message`)
                // only once it is valid.
                let event = match kind {
                    MessageKind::Text => match core::str::from_utf8(payload) {
                        Ok(text) => Event::Text(text),
                        Err(_) => return Err(writer.fail(WsError::InvalidUtf8)),
                    },
                    MessageKind::Binary => Event::Binary(payload),
                };
                reader.messages_in = reader.messages_in.saturating_add(1);
                reader.lent = Some(Lent::Input(kind, start, end));
                return Ok(event);
            }

            reader.pos += header_len;
            if reader.message.is_none() && kind == MessageKind::Text {
                // Reuse the binary buffer's allocation; it is empty here, so
                // the conversion checks nothing.
                let bytes = core::mem::take(&mut reader.msg);
                reader.text = String::from_utf8(bytes).unwrap_or_default();
                reader.text.clear();
            }
            reader.message = Some(kind);
            // Nothing is reserved for the announced length: it is the
            // peer's claim, so 14 bytes of header could hold a frame budget
            // of memory. The buffer grows as payload bytes arrive, to at
            // most eight times what arrived (see `room`).
            let streaming = Streaming {
                kind,
                fin: header.fin,
                remaining: header.payload_len,
                mask: header.mask,
                phase: 0,
            };
            // The streaming step at the top of the loop reads the payload
            // (an empty fragment completes at once there, and may end the
            // message).
            reader.frame = Some(streaming);
        }
    }
}

impl Connection {
    /// Sends a text message (split into frames of at most
    /// [`Limits::send_frame`] bytes when larger).
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] after a Close frame was sent, or while a
    /// fragmented message is being sent.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text("hi").unwrap();
    /// assert_eq!(conn.output(), [0x81, 0x02, b'h', b'i']);
    /// ```
    pub fn send_text(&mut self, text: &str) -> Result<(), WsError> {
        self.writer
            .send_message(&self.limits, MessageKind::Text, text.as_bytes())
    }

    /// Sends a binary message (split like [`send_text`](Self::send_text)).
    ///
    /// # Errors
    ///
    /// As [`send_text`](Self::send_text).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_binary(&[1, 2, 3]).unwrap();
    /// assert_eq!(conn.output(), [0x82, 0x03, 1, 2, 3]);
    /// ```
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), WsError> {
        self.writer
            .send_message(&self.limits, MessageKind::Binary, data)
    }

    /// Sends one fragment of a text message; `fin` ends the message. Each
    /// fragment is a `&str`, so the message is valid UTF-8 whole. Control
    /// frames may be sent between fragments; other messages may not.
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] after a Close frame was sent, or while a
    /// fragmented binary message is being sent.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text_fragment("Hel", false).unwrap();
    /// conn.send_text_fragment("lo", true).unwrap();
    /// // RFC 6455 section 5.7: a fragmented unmasked "Hello".
    /// assert_eq!(conn.output(), [0x01, 0x03, b'H', b'e', b'l', 0x80, 0x02, b'l', b'o']);
    /// ```
    pub fn send_text_fragment(&mut self, text: &str, fin: bool) -> Result<(), WsError> {
        self.writer
            .send_fragment(&self.limits, MessageKind::Text, text.as_bytes(), fin)
    }

    /// Sends one fragment of a binary message; `fin` ends the message.
    ///
    /// # Errors
    ///
    /// As [`send_text_fragment`](Self::send_text_fragment).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_binary_fragment(&[1], false).unwrap();
    /// conn.send_ping(b"").unwrap();
    /// conn.send_binary_fragment(&[2], true).unwrap();
    /// assert_eq!(conn.output(), [0x02, 0x01, 1, 0x89, 0x00, 0x80, 0x01, 2]);
    /// ```
    pub fn send_binary_fragment(&mut self, data: &[u8], fin: bool) -> Result<(), WsError> {
        self.writer
            .send_fragment(&self.limits, MessageKind::Binary, data, fin)
    }

    /// Sends a Ping (payload at most 125 bytes).
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] for a payload over 125 bytes;
    /// [`WsError::Refused`] after a Close frame was sent.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_ping(b"t=1").unwrap();
    /// assert_eq!(conn.output(), [0x89, 0x03, b't', b'=', b'1']);
    /// assert!(conn.send_ping(&[0; 126]).is_err());
    /// ```
    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.writer.send_control(Opcode::Ping, payload)
    }

    /// Sends an unsolicited Pong (a one-way heartbeat). Replies to Pings
    /// are automatic.
    ///
    /// # Errors
    ///
    /// As [`send_ping`](Self::send_ping).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_pong(b"").unwrap();
    /// assert_eq!(conn.output(), [0x8A, 0x00]);
    /// ```
    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.writer.send_control(Opcode::Pong, payload)
    }

    /// Starts the closing handshake with `code` and `reason` (at most 123
    /// bytes of UTF-8). Keep polling: the peer's Close completes the
    /// handshake ([`Event::Close`], then [`State::Closed`]).
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] for a code that may not be sent (1005,
    /// 1006, 1015, unassigned codes; see [`CloseCode::is_sendable`]) or a
    /// reason over 123 bytes; [`WsError::Refused`] if a Close frame was
    /// already sent. A refused call sends nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, Connection};
    ///
    /// let mut conn = Connection::server();
    /// conn.close(CloseCode::NORMAL, "done").unwrap();
    /// assert_eq!(conn.output(), [0x88, 0x06, 0x03, 0xE8, b'd', b'o', b'n', b'e']);
    /// assert!(conn.send_text("late").is_err());
    /// ```
    pub fn close(&mut self, code: CloseCode, reason: &str) -> Result<(), WsError> {
        self.writer.close(Some(code), reason)
    }

    /// The bytes waiting to be written to the transport (including queued
    /// Pong and Close replies).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// assert!(conn.output().is_empty());
    /// conn.send_text("x").unwrap();
    /// assert_eq!(conn.output().len(), 3);
    /// ```
    pub fn output(&mut self) -> &[u8] {
        self.writer.out.get(self.writer.out_pos..).unwrap_or(&[])
    }

    /// Marks `n` bytes of [`output`](Self::output) as written.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text("abc").unwrap(); // 2 header bytes + "abc"
    /// conn.advance_output(3);
    /// assert_eq!(conn.output(), b"bc");
    /// ```
    pub fn advance_output(&mut self, n: usize) {
        let w = &mut self.writer;
        let before = w.out_pos;
        w.out_pos = w.out_pos.saturating_add(n).min(w.out.len());
        w.bytes_out = w.bytes_out.saturating_add((w.out_pos - before) as u64);
        if w.pong_at.is_some_and(|offset| offset.get() <= w.out_pos) {
            // Part of the Pong is on the wire: it can no longer be replaced.
            w.pong_at = None;
        }
        if w.out_pos == w.out.len() {
            if w.out.capacity() > self.limits.retain() {
                free_vec(&mut w.out);
            } else {
                w.out.clear();
            }
            w.out_pos = 0;
            w.data_end = 0;
            w.pong_at = None;
        } else if w.out_pos > OUT_COMPACT && w.out_pos > w.out.len() / 2 {
            let _drained = w.out.drain(..w.out_pos);
            w.pong_at = w
                .pong_at
                .and_then(|offset| NonZeroUsize::new(offset.get() - w.out_pos));
            w.data_end = w.data_end.saturating_sub(w.out_pos);
            w.out_pos = 0;
        }
    }
}

impl Connection {
    /// Sets the keepalive and timeout rules (see [`Keepalive`]); they take
    /// effect at the next [`on_time`](Self::on_time). A running close
    /// deadline stays fixed.
    ///
    /// # Examples
    ///
    /// See [`on_time`](Self::on_time).
    #[must_use]
    pub fn with_keepalive(mut self, keepalive: Keepalive) -> Self {
        self.clock.set(keepalive);
        self
    }

    /// Applies the keepalive rules at `now`, the caller's monotonic time.
    /// Call it after each read and at [`next_deadline`](Self::next_deadline);
    /// with nothing due it does almost nothing. Any input byte since the
    /// last call counts as activity.
    ///
    /// Order within one tick: a close timeout, then the idle timeout, then
    /// the message timeout, then a keepalive Ping. Poll the input you have
    /// before ticking: a message that completes in the buffered bytes is
    /// not timed out.
    ///
    /// # Errors
    ///
    /// [`WsError::IdleTimeout`] (Close 1001 queued),
    /// [`WsError::CloseTimeout`] (nothing more sent; close the transport),
    /// [`WsError::MessageTimeout`] (Close 1008 queued). Each is returned
    /// once; the connection is then [`State::Closed`] and later ticks
    /// return `Ok(Tick::Nothing)`.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// use straumr_ws::{Connection, Keepalive, Millis, Tick, WsError};
    ///
    /// let keepalive = Keepalive::new()
    ///     .with_ping_interval(Duration::from_secs(30))
    ///     .with_idle_timeout(Duration::from_secs(75));
    /// let mut conn = Connection::server().with_keepalive(keepalive);
    /// assert_eq!(conn.on_time(Millis(0))?, Tick::Nothing);
    /// assert_eq!(conn.next_deadline(), Some(Millis(30_000)));
    ///
    /// // Silence: a Ping carrying the time goes out at 30 s...
    /// assert_eq!(conn.on_time(Millis(30_000))?, Tick::PingQueued);
    /// assert_eq!(conn.output()[..2], [0x89, 0x08]);
    /// // ...and at 75 s the connection gives up, queuing Close 1001.
    /// assert_eq!(conn.on_time(Millis(75_000)), Err(WsError::IdleTimeout));
    /// # Ok::<(), WsError>(())
    /// ```
    pub fn on_time(&mut self, now: Millis) -> Result<Tick, WsError> {
        self.tick(Duration::from_millis(now.0))
    }

    /// Establish the idle baseline without judging the peer. Even a zero
    /// timeout has to let the driver poll buffered input before it ticks.
    pub(crate) fn start_driver(&mut self) {
        self.clock
            .last_rx
            .get_or_insert(ClockMillis::new(self.clock.now));
        if !self.is_open() {
            self.start_ending(Duration::ZERO);
        }
    }

    /// Drivers keep the fractional millisecond for a failure on this tick.
    /// They check expiry against the same sample before calling this, so
    /// the parser stays live for their late search.
    pub(crate) fn tick(&mut self, elapsed: Duration) -> Result<Tick, WsError> {
        let now = Millis::from_duration(elapsed).max(self.clock.now);
        self.clock.now = now;
        if !self.is_open() && !self.should_close_transport() {
            self.start_ending(elapsed);
            if self.ending_expired(elapsed) {
                if self.state() == State::Closing {
                    self.give_up(GiveUp::CloseTimeout);
                    return Err(WsError::CloseTimeout);
                }
                // Only draining or waiting for EOF. The protocol outcome
                // was already delivered, so there is no second error.
                self.expire_transport();
                straumr_diagnostics::report!(straumr_diagnostics::Event::WsCloseTimeout);
            }
        }
        if self.state() == State::Closed {
            return Ok(Tick::Nothing);
        }
        let clock = &mut self.clock;
        let reader = &mut self.reader;
        let writer = &mut self.writer;
        if reader.arrived || clock.last_rx.is_none() {
            reader.arrived = false;
            clock.last_rx = Some(ClockMillis::new(now));
            clock.ping_sent = false;
        }
        let is_due = |at, after| due(at, after).is_some_and(|d| d <= now);
        if is_due(clock.last_rx, clock.idle) {
            clock.start_ending(elapsed);
            straumr_diagnostics::report!(straumr_diagnostics::Event::WsIdleTimeout);
            return Err(writer.fail(WsError::IdleTimeout));
        }
        if progress_overdue(clock, reader, now) {
            clock.start_ending(elapsed);
            return Err(writer.fail(WsError::MessageTimeout));
        }
        if !clock.ping_sent
            && matches!(writer.phase, Phase::Open(_))
            && is_due(clock.last_rx, clock.ping)
        {
            // Marked as sent even when the output is full, so the deadline
            // moves on instead of firing on every tick.
            clock.ping_sent = true;
            if writer.queue_ping(&now.as_u64().to_be_bytes()) {
                return Ok(Tick::PingQueued);
            }
        }
        Ok(Tick::Nothing)
    }

    /// Runs only the clocks that bound an unfinished message and an
    /// unfinished frame header or control frame. A driver calls it
    /// after an event, where [`on_time`](Self::on_time) would be wrong: an
    /// application that was slow between two buffered events is not an idle
    /// peer.
    pub(crate) fn check_progress(&mut self, elapsed: Duration) -> Result<(), WsError> {
        if self.state() == State::Closed || self.ending_expired(elapsed) {
            return Ok(());
        }
        let now = Millis::from_duration(elapsed).max(self.clock.now);
        self.clock.now = now;
        if progress_overdue(&mut self.clock, &self.reader, now) {
            self.start_ending(elapsed);
            return Err(self.writer.fail(WsError::MessageTimeout));
        }
        Ok(())
    }

    /// Whether an input buffer is allocated, or will be needed for the rest
    /// of a message.
    #[cfg(feature = "tokio")]
    pub(crate) fn holds_input(&self) -> bool {
        self.reader.in_message() || !self.reader.input.is_empty()
    }

    /// The first Close or failure starts one deadline, including a write
    /// failure while buffered input is still being delivered.
    pub(crate) fn start_ending(&mut self, now: Duration) {
        self.clock.start_ending(now);
    }

    /// Stays available to a driver through flush and shutdown, even when
    /// there is no more work for `on_time`.
    pub(crate) fn close_deadline(&self) -> Option<Millis> {
        self.clock.close_deadline()
    }

    pub(crate) fn ending_expired(&self, now: Duration) -> bool {
        self.close_deadline()
            .is_some_and(|at| at <= Millis::from_duration(now).max(self.clock.now))
    }

    /// No further input will be parsed. Never queue a Close on a broken
    /// stream or past the deadline, and preserve an existing outcome.
    pub(crate) fn give_up(&mut self, why: GiveUp) {
        let by = match self.writer.phase {
            Phase::Closed {
                by,
                transport: TransportEnd::Draining(_),
            } => by,
            Phase::Closed { .. } => return,
            Phase::Open(_) | Phase::Closing(_) => ClosedBy::Failed,
        };
        let transport = match why {
            GiveUp::CloseTimeout => {
                straumr_diagnostics::report!(straumr_diagnostics::Event::WsCloseTimeout);
                TransportEnd::TimedOut
            }
            GiveUp::Transport => TransportEnd::Broken,
        };
        self.writer.phase = Phase::Closed { by, transport };
    }

    /// Expiry alone can end the transport wait only *after* the parser
    /// finished. A driver may still find a buffered Close at the deadline.
    pub(crate) fn expire_transport(&mut self) {
        if let Phase::Closed {
            by,
            transport: TransportEnd::Draining(_),
        } = self.writer.phase
        {
            self.writer.phase = Phase::Closed {
                by,
                transport: TransportEnd::TimedOut,
            };
        }
    }

    /// The earliest time at which [`on_time`](Self::on_time) has work, or
    /// `None` when no timer is armed: sleep until then, and an idle
    /// connection costs no CPU. A fresh connection has no deadline. Call
    /// `on_time` after a Close or failure to start the close timer. Until
    /// then its deadline is projected from the latest tick.
    ///
    /// # Examples
    ///
    /// See [`on_time`](Self::on_time).
    #[must_use]
    pub fn next_deadline(&self) -> Option<Millis> {
        let c = &self.clock;
        if self.should_close_transport() {
            return None;
        }
        let close = if self.is_open() {
            c.close_deadline()
        } else {
            c.next_close()
        };
        if self.state() == State::Closed {
            return close;
        }
        let ping = if !c.ping_sent && matches!(self.writer.phase, Phase::Open(_)) {
            due(c.last_rx, c.ping)
        } else {
            None
        };
        let idle = due(c.last_rx, c.idle);
        let r = &self.reader;
        let message = c
            .message_timer
            .deadline(r.in_message(), r.messages_in, c.now, c.message);
        let partial = c
            .partial_timer
            .deadline(r.in_partial(), r.frames_in, c.now, c.message);
        [ping, idle, close, message, partial]
            .into_iter()
            .flatten()
            .min()
    }

    /// Whether to close the transport. A server closes first after the
    /// handshake (RFC 6455 section 7.1.1). A client also waits for EOF
    /// unless the connection failed. Expiry ends the wait even with
    /// unwritten output.
    ///
    /// This checks only that the engine handed its bytes to the caller
    /// via [`advance_output`](Self::advance_output). The caller must also
    /// flush any transport buffers before graceful shutdown, or abandon
    /// them on failure or expiry.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, Connection};
    ///
    /// let mut server = Connection::server();
    /// server.close(CloseCode::NORMAL, "")?;
    /// assert_eq!(server.feed(&[0x88, 0x82, 0, 0, 0, 0, 0x03, 0xE8]), 8); // the client's echo
    /// let _ = server.poll()?;
    /// assert!(!server.should_close_transport()); // our Close is not written yet
    /// let n = server.output().len();
    /// server.advance_output(n);
    /// assert!(server.should_close_transport());
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    #[must_use]
    pub fn should_close_transport(&self) -> bool {
        let drain = match self.writer.phase {
            Phase::Closed {
                transport: TransportEnd::TimedOut | TransportEnd::Broken,
                ..
            } => Drain::Abandoned,
            _ if self.writer.pending() > 0 => Drain::Pending,
            _ => Drain::Drained,
        };
        self.transport_end(drain)
    }

    /// A driver supplies the actual flush state. Abandonment permits
    /// teardown but does not make a flushing shutdown safe.
    pub(crate) fn transport_end(&self, drain: Drain) -> bool {
        let Phase::Closed { by, transport } = self.writer.phase else {
            return false;
        };
        match drain {
            Drain::Pending => false,
            Drain::Abandoned => true,
            Drain::Drained => {
                self.role() == Role::Server
                    || !matches!(by, ClosedBy::PeerClose)
                    || !matches!(transport, TransportEnd::Draining(InputEnd::Reading))
            }
        }
    }

    /// Bytes waiting for the transport.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text("abc")?;
    /// assert_eq!(conn.buffered_output(), 5);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    #[must_use]
    pub fn buffered_output(&self) -> usize {
        self.writer.pending()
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
        if let Endpoint::Client(Masks::Ready(masks)) = &mut self.writer.endpoint {
            masks.release();
        }
    }

    fn release_idle_buffers(&mut self) {
        let r = &mut self.reader;
        if r.pos == r.filled {
            free_vec(&mut r.input);
            r.pos = 0;
            r.filled = 0;
            r.lent = None;
        }
        if !r.in_message() {
            free_vec(&mut r.msg);
            free_text(&mut r.text);
            r.carry_len = 0;
            r.delivered = false;
            r.lent = None;
        }
        let w = &mut self.writer;
        if w.out_pos == w.out.len() {
            free_vec(&mut w.out);
            w.out_pos = 0;
            w.data_end = 0;
            w.pong_at = None;
        }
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
        self.reader.input.capacity()
            + self.reader.msg.capacity()
            + self.reader.text.capacity()
            + self.writer.out.capacity()
            + match &self.writer.endpoint {
                Endpoint::Client(Masks::Ready(masks)) => masks.heap(),
                _ => 0,
            }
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
        let r = &mut self.reader;
        wipe_vec(&mut r.input);
        wipe_vec(&mut r.msg);
        let mut text = core::mem::take(&mut r.text).into_bytes();
        wipe_vec(&mut text);
        r.carry = [0; 4];
        r.carry_len = 0;
        r.pos = 0;
        r.filled = 0;
        r.lent = None;
        r.frame = None;
        r.message = None;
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
            bytes_out: w.bytes_out,
            frames_in: r.frames_in,
            messages_in: r.messages_in,
            messages_out: w.messages_out,
            pings_in: r.pings_in,
            pongs_in: r.pongs_in,
            closes_in: r.closes_in,
        }
    }

    /// Polls for a message, moving large allocations out of the reader.
    pub(crate) fn poll_message(&mut self) -> Result<Polled<Message>, WsError> {
        let event = self.poll()?;
        match event {
            Event::NeedInput => return Ok(Polled::NeedInput),
            Event::Close(frame) => return Ok(Polled::Close(owned_close(frame))),
            Event::Closed => return Ok(Polled::Closed),
            // Large data is taken from the reader below.
            Event::Text(t) if t.len() >= MOVE_MIN => {}
            Event::Binary(b) if b.len() >= MOVE_MIN => {}
            event => {
                if let Some(message) = event.to_message() {
                    return Ok(Polled::Message(message));
                }
            }
        }
        let r = &mut self.reader;
        // A buffer more than half empty is copied: moving it would hand the
        // caller memory for what the peer claimed, not for what it sent.
        let tight = |len: usize, capacity: usize| capacity / 2 <= len;
        let message = match r.lent.take() {
            Some(Lent::Reassembled(MessageKind::Text)) => {
                Message::Text(if tight(r.text.len(), r.text.capacity()) {
                    core::mem::take(&mut r.text)
                } else {
                    r.text.clone()
                })
            }
            Some(Lent::Reassembled(MessageKind::Binary)) => {
                Message::Binary(if tight(r.msg.len(), r.msg.capacity()) {
                    core::mem::take(&mut r.msg)
                } else {
                    r.msg.clone()
                })
            }
            Some(Lent::Input(kind, start, end)) => {
                // budget: max_message: the delivered message, owned
                let bytes = r.input.get(start..end).unwrap_or(&[]).to_vec();
                match kind {
                    // `poll` validated it, so this cannot fail.
                    MessageKind::Text => {
                        Message::Text(String::from_utf8(bytes).map_err(|_| WsError::InvalidUtf8)?)
                    }
                    MessageKind::Binary => Message::Binary(bytes),
                }
            }
            None => return Ok(Polled::NeedInput),
        };
        Ok(Polled::Message(message))
    }

    pub(crate) fn poll_into(&mut self, into: &mut Vec<u8>) -> Result<Polled<Received>, WsError> {
        // budget: max_message: a copy of a control payload (125 bytes).
        Ok(match self.poll()? {
            Event::Text(_) | Event::Binary(_) => match self.detach_message(into) {
                Some(kind) => Polled::Message(Received::Data(kind)),
                None => Polled::NeedInput,
            },
            Event::Close(frame) => Polled::Close(owned_close(frame)),
            Event::NeedInput => Polled::NeedInput,
            Event::Closed => Polled::Closed,
            Event::Ping(data) => Polled::Message(Received::Control(Message::Ping(data.to_vec()))),
            Event::Pong(data) => Polled::Message(Received::Control(Message::Pong(data.to_vec()))),
        })
    }

    pub(crate) fn poll_close_search<T>(&mut self) -> Result<Polled<T>, WsError> {
        Ok(match self.poll()? {
            Event::Close(frame) => Polled::Close(owned_close(frame)),
            Event::NeedInput => Polled::NeedInput,
            Event::Closed => Polled::Closed,
            _ => Polled::Discarded,
        })
    }

    /// Moves the message the last [`poll`](Self::poll) returned
    /// ([`Event::Text`] or [`Event::Binary`]) into `into`, clearing `into`
    /// first, and returns its kind. A reassembled message is moved by
    /// swapping buffers, with no copy (the connection keeps `into`'s old
    /// allocation for the next message); a single-frame message lent from
    /// the input buffer is copied (at most the input buffer size).
    ///
    /// Returns `None`, changing nothing, when the last poll returned no data
    /// message, or when input was fed since.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Event, MessageKind};
    ///
    /// let mut conn = Connection::server();
    /// assert_eq!(conn.feed(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']), 8); // masked "hi"
    /// assert!(matches!(conn.poll()?, Event::Text(_)));
    /// let mut owned = Vec::new();
    /// assert_eq!(conn.detach_message(&mut owned), Some(MessageKind::Text));
    /// assert_eq!(owned, b"hi");
    /// assert_eq!(conn.detach_message(&mut owned), None); // already taken
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn detach_message(&mut self, into: &mut Vec<u8>) -> Option<MessageKind> {
        let r = &mut self.reader;
        let lent = r.lent.take()?;
        into.clear();
        match lent {
            Lent::Reassembled(MessageKind::Text) => {
                let text = core::mem::take(&mut r.text).into_bytes();
                // `into` was cleared, so it is valid UTF-8 and the text
                // buffer goes on in the caller's allocation.
                r.text = String::from_utf8(core::mem::replace(into, text)).unwrap_or_default();
                Some(MessageKind::Text)
            }
            Lent::Reassembled(kind) => {
                core::mem::swap(into, &mut r.msg);
                Some(kind)
            }
            Lent::Input(kind, start, end) => {
                // budget: max_message: the delivered message, into the caller's buffer
                into.extend_from_slice(r.input.get(start..end).unwrap_or(&[]));
                Some(kind)
            }
        }
    }

    /// Sends an owned [`Message`]: text, binary, Ping, Pong, or Close (a
    /// `Close(None)` sends a Close with no status code).
    ///
    /// # Errors
    ///
    /// As the matching call ([`send_text`](Self::send_text),
    /// [`send_ping`](Self::send_ping), [`close`](Self::close), ...).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Message};
    ///
    /// let mut conn = Connection::server();
    /// conn.send(&Message::from("hi"))?;
    /// conn.send(&Message::Close(None))?;
    /// assert_eq!(conn.output(), [0x81, 0x02, b'h', b'i', 0x88, 0x00]);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send(&mut self, message: &Message) -> Result<(), WsError> {
        match message {
            Message::Text(text) => self.send_text(text),
            Message::Binary(data) => self.send_binary(data),
            Message::Ping(payload) => self.send_ping(payload),
            Message::Pong(payload) => self.send_pong(payload),
            Message::Close(Some((code, reason))) => self.close(*code, reason),
            Message::Close(None) => self.writer.close(None, ""),
        }
    }

    /// Appends a [`PreparedMessage`]: one copy of frames encoded once, for
    /// broadcast.
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] for the client role (a client masks each
    /// frame with a fresh key), after a Close was sent, or while a
    /// fragmented message is being sent; [`WsError::OutputFull`].
    ///
    /// # Examples
    ///
    /// See [`PreparedMessage`].
    pub fn send_prepared(&mut self, message: &PreparedMessage) -> Result<(), WsError> {
        self.writer.send_prepared(message)
    }
}

/// The output side of a [`Connection`], from
/// [`poll_split`](Connection::poll_split): the same send rules and the same
/// output budget, while the event still borrows the input side.
///
/// # Examples
///
/// See [`Connection::poll_split`].
pub struct Sender<'a> {
    writer: &'a mut Writer,
    limits: &'a Limits,
}

impl fmt::Debug for Sender<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sender")
            .field("pending_output", &self.writer.pending())
            .finish()
    }
}

impl Sender<'_> {
    /// As [`Connection::send_text`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_text`].
    ///
    /// # Examples
    ///
    /// See [`Connection::poll_split`].
    pub fn send_text(&mut self, text: &str) -> Result<(), WsError> {
        self.writer
            .send_message(self.limits, MessageKind::Text, text.as_bytes())
    }

    /// As [`Connection::send_binary`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_binary`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Event};
    ///
    /// let mut conn = Connection::server();
    /// assert_eq!(conn.feed(&[0x82, 0x81, 0, 0, 0, 0, 9]), 7); // masked binary [9]
    /// let (event, mut sender) = conn.poll_split()?;
    /// if let Event::Binary(data) = event {
    ///     sender.send_binary(data)?;
    /// }
    /// assert_eq!(conn.output(), [0x82, 0x01, 9]);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), WsError> {
        self.writer
            .send_message(self.limits, MessageKind::Binary, data)
    }

    /// As [`Connection::send_ping`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_ping`].
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// let (_, mut sender) = conn.poll_split()?;
    /// sender.send_ping(b"t")?;
    /// assert_eq!(conn.output(), [0x89, 0x01, b't']);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.writer.send_control(Opcode::Ping, payload)
    }

    /// As [`Connection::send_pong`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_pong`].
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// let (_, mut sender) = conn.poll_split()?;
    /// sender.send_pong(b"")?;
    /// assert_eq!(conn.output(), [0x8A, 0x00]);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.writer.send_control(Opcode::Pong, payload)
    }

    /// As [`Connection::close`].
    ///
    /// # Errors
    ///
    /// As [`Connection::close`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::CloseCode;
    ///
    /// let mut conn = straumr_ws::Connection::server();
    /// let (_, mut sender) = conn.poll_split()?;
    /// sender.close(CloseCode::POLICY_VIOLATION, "session ended")?;
    /// assert_eq!(conn.state(), straumr_ws::State::Closing);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn close(&mut self, code: CloseCode, reason: &str) -> Result<(), WsError> {
        self.writer.close(Some(code), reason)
    }

    /// As [`Connection::send_prepared`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_prepared`].
    ///
    /// # Examples
    ///
    /// ```
    /// let update = straumr_ws::PreparedMessage::text("tick");
    /// let mut conn = straumr_ws::Connection::server();
    /// let (_, mut sender) = conn.poll_split()?;
    /// sender.send_prepared(&update)?;
    /// assert_eq!(conn.output(), update.as_bytes());
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send_prepared(&mut self, message: &PreparedMessage) -> Result<(), WsError> {
        self.writer.send_prepared(message)
    }
}

/// Whether the message in progress, or an incomplete frame header or control
/// frame, has been so for longer than the message timeout. The message's
/// clock runs from its first frame to its last, whatever comes between. The
/// other starts over with every frame completed, so it catches a peer that
/// trickles one frame and not one that keeps sending whole ones.
fn progress_overdue(clock: &mut Clock, reader: &Reader, now: Millis) -> bool {
    let limit = clock.message;
    // Both are observed: each records its start even when the other is due.
    let message = clock
        .message_timer
        .observe(reader.in_message(), reader.messages_in, now, limit);
    let partial = clock
        .partial_timer
        .observe(reader.in_partial(), reader.frames_in, now, limit);
    message || partial
}

/// Parses and validates a Close payload (RFC 6455 section 5.5.1).
fn parse_close(payload: &[u8]) -> Result<Option<CloseFrame<'_>>, WsError> {
    match payload {
        [] => Ok(None),
        [_] => Err(WsError::InvalidClosePayload),
        [hi, lo, reason @ ..] => {
            let code = CloseCode::new(u16::from_be_bytes([*hi, *lo]));
            if !code.is_sendable() {
                return Err(WsError::InvalidCloseCode);
            }
            let reason = core::str::from_utf8(reason).map_err(|_| WsError::InvalidUtf8)?;
            Ok(Some(CloseFrame { code, reason }))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::vec;

    use super::*;

    fn masked(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let opcode = Opcode::from_u8(opcode).unwrap();
        FrameHeader::new(opcode, fin, payload.len() as u64)
            .with_mask([1, 2, 3, 4])
            .encode(&mut out)
            .unwrap();
        let start = out.len();
        out.extend_from_slice(payload);
        apply_mask(&mut out[start..], [1, 2, 3, 4], 0);
        out
    }

    #[test]
    fn test_ending_starts_once_and_rounds_up() {
        let mut conn = Connection::server()
            .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(100)));
        conn.close(CloseCode::NORMAL, "").unwrap();
        assert_eq!(conn.close_deadline(), None);
        assert!(!conn.ending_expired(Duration::MAX));
        conn.start_ending(Duration::from_micros(1_500));
        conn.start_ending(Duration::from_millis(50));
        conn = conn.with_keepalive(Keepalive::new());
        assert_eq!(conn.close_deadline(), Some(Millis(102)));
        assert_eq!(conn.next_deadline(), Some(Millis(102)));
        assert!(!conn.ending_expired(Duration::from_micros(101_999)));
        assert!(conn.ending_expired(Duration::from_millis(102)));
        // Observation alone must leave the late search possible.
        conn.expire_transport();
        assert_eq!(conn.state(), State::Closing);
        assert!(!conn.transport_end(Drain::Abandoned));
        conn.give_up(GiveUp::CloseTimeout);
        assert_eq!(conn.state(), State::Closed);
        assert!(conn.should_close_transport());
        assert_eq!(conn.next_deadline(), None);
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
    }

    #[test]
    fn test_ending_without_a_timeout_never_expires() {
        let mut conn =
            Connection::server().with_keepalive(Keepalive::new().with_close_timeout(Duration::MAX));
        conn.close(CloseCode::NORMAL, "").unwrap();
        conn.start_ending(Duration::ZERO);
        assert_eq!(conn.close_deadline(), None);
        assert_eq!(conn.next_deadline(), None);
        assert!(!conn.ending_expired(Duration::MAX));
    }

    #[test]
    fn test_ending_retains_a_saturated_deadline() {
        let mut conn = Connection::server()
            .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(1)));
        conn.start_ending(Duration::from_millis(u64::MAX));
        conn.start_ending(Duration::ZERO);
        assert_eq!(conn.close_deadline(), Some(Millis(u64::MAX)));
        assert!(conn.ending_expired(Duration::from_millis(u64::MAX)));
    }

    #[test]
    fn test_transport_end_distinguishes_handoff_flush_and_abandonment() {
        let mut server = Connection::server();
        let wire = masked(8, true, b"");
        assert_eq!(server.feed(&wire), wire.len());
        assert!(matches!(server.poll(), Ok(Event::Close(None))));
        server.start_ending(Duration::ZERO);
        assert!(!server.should_close_transport());
        server.advance_output(usize::MAX);
        assert!(server.should_close_transport());
        assert_eq!(server.next_deadline(), None);
        assert_eq!(server.close_deadline(), Some(Millis(5000)));
        assert!(!server.transport_end(Drain::Pending));
        assert!(server.transport_end(Drain::Drained));

        let mut client = Connection::client_with_seed([1; 32]);
        assert_eq!(client.feed(&[0x88, 0]), 2);
        assert!(matches!(client.poll(), Ok(Event::Close(None))));
        client.advance_output(usize::MAX);
        assert!(!client.transport_end(Drain::Drained));
        assert!(client.transport_end(Drain::Abandoned));
        assert_eq!(client.on_time(Millis(7)), Ok(Tick::Nothing));
        assert_eq!(client.on_time(Millis(5007)), Ok(Tick::Nothing));
        assert!(client.transport_end(Drain::Drained));
        assert!(client.should_close_transport());
    }

    #[test]
    fn test_write_failure_deadline_while_parsing_buffered_input() {
        let mut conn = Connection::client_with_seed([1; 32]);
        conn.send_text("queued").unwrap();
        assert_eq!(conn.feed(&[0x81, 1, b'x']), 3);
        conn.start_ending(Duration::from_millis(42));
        assert_eq!(conn.next_deadline(), Some(Millis(5042)));
        assert!(matches!(conn.poll(), Ok(Event::Text("x"))));
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        conn.give_up(GiveUp::Transport);
        assert_eq!(conn.state(), State::Closed);
        assert!(conn.should_close_transport());
        assert_eq!(conn.next_deadline(), None);
        assert_eq!(
            conn.send_text("y"),
            Err(WsError::Refused(CallRefusal::ConnectionFailed))
        );
        assert!(matches!(
            conn.writer.phase,
            Phase::Closed {
                transport: TransportEnd::Broken,
                ..
            }
        ));
    }

    #[test]
    fn test_receive_streamed_and_fast_path_same_events() {
        let frame = masked(0x1, true, "κόσμε".as_bytes());
        let mut whole = Connection::server();
        assert_eq!(whole.feed(&frame), frame.len());
        assert!(matches!(whole.poll().unwrap(), Event::Text("κόσμε")));
        let mut bytewise = Connection::server();
        let mut got = None;
        for b in &frame {
            assert_eq!(bytewise.feed(core::slice::from_ref(b)), 1);
            if let Event::Text(t) = bytewise.poll().unwrap() {
                got = Some(std::string::String::from(t));
            }
        }
        assert_eq!(got.as_deref(), Some("κόσμε"));
    }

    #[test]
    fn test_fragments_empty_pieces_delivered() {
        let mut conn = Connection::server();
        let mut wire = masked(0x1, false, b"");
        wire.extend(masked(0x0, false, b""));
        wire.extend(masked(0x0, true, b""));
        wire.extend(masked(0x2, true, b""));
        assert_eq!(conn.feed(&wire), wire.len());
        assert!(matches!(conn.poll().unwrap(), Event::Text("")));
        assert!(matches!(conn.poll().unwrap(), Event::Binary(b"")));
        assert!(matches!(conn.poll().unwrap(), Event::NeedInput));
    }

    #[test]
    fn send_after_eof_reports_failure_without_a_close_frame() {
        let mut conn = Connection::server();
        conn.feed_eof();
        assert_eq!(conn.poll().unwrap_err(), WsError::UnexpectedEof);
        assert!(conn.output().is_empty());
        assert_eq!(
            conn.send_text("x"),
            Err(WsError::Refused(CallRefusal::ConnectionFailed))
        );
    }

    #[test]
    fn test_send_wrong_state_refused() {
        let mut conn = Connection::server();
        conn.send_text_fragment("a", false).unwrap();
        assert!(matches!(
            conn.send_text("b"),
            Err(WsError::Refused(CallRefusal::FragmentInProgress {
                kind: MessageKind::Text
            }))
        ));
        assert!(matches!(
            conn.send_binary_fragment(b"b", true),
            Err(WsError::Refused(CallRefusal::OtherKindInProgress))
        ));
        conn.send_text_fragment("c", true).unwrap();
        assert!(matches!(
            conn.close(CloseCode::NO_STATUS, ""),
            Err(WsError::Refused(CallRefusal::CloseCodeNotSendable))
        ));
        let long = "x".repeat(124);
        assert!(matches!(
            conn.close(CloseCode::NORMAL, &long),
            Err(WsError::Refused(CallRefusal::ReasonTooLong))
        ));
        conn.close(CloseCode::NORMAL, "").unwrap();
        assert!(matches!(
            conn.close(CloseCode::NORMAL, ""),
            Err(WsError::Refused(CallRefusal::CloseAlreadySent))
        ));
        assert!(matches!(
            conn.send_ping(b""),
            Err(WsError::Refused(CallRefusal::CloseAlreadySent))
        ));
    }

    #[test]
    fn test_send_over_send_frame_split_into_frames() {
        let mut conn = Connection::server().with_limits(Limits::new().with_send_frame(200));
        conn.send_binary(&vec![7u8; 450]).unwrap();
        let out = conn.output().to_vec();
        let (h1, n1) = FrameHeader::decode(&out).unwrap().unwrap();
        assert_eq!(
            (h1.opcode, h1.fin, h1.payload_len),
            (Opcode::Binary, false, 200)
        );
        let rest = &out[n1 + 200..];
        let (h2, n2) = FrameHeader::decode(rest).unwrap().unwrap();
        assert_eq!(
            (h2.opcode, h2.fin, h2.payload_len),
            (Opcode::Continuation, false, 200)
        );
        let (h3, _) = FrameHeader::decode(&rest[n2 + 200..]).unwrap().unwrap();
        assert_eq!(
            (h3.opcode, h3.fin, h3.payload_len),
            (Opcode::Continuation, true, 50)
        );
    }

    #[test]
    fn test_output_advance_compacts_written_prefix() {
        let mut conn = Connection::server();
        for _ in 0..100 {
            conn.send_binary(&[0u8; 1000]).unwrap();
        }
        let total = conn.output().len();
        conn.advance_output(70_000);
        assert_eq!(conn.output().len(), total - 70_000);
        conn.advance_output(usize::MAX);
        assert!(conn.output().is_empty());
    }

    #[test]
    fn test_pong_unwritten_replaced_by_latest() {
        let mut conn = Connection::server();
        let mut wire = masked(0x9, true, b"one");
        wire.extend(masked(0x9, true, b"two"));
        assert_eq!(conn.feed(&wire), wire.len());
        assert!(matches!(conn.poll().unwrap(), Event::Ping(b"one")));
        assert!(matches!(conn.poll().unwrap(), Event::Ping(b"two")));
        assert_eq!(conn.output(), [0x8A, 0x03, b't', b'w', b'o']);
    }

    #[test]
    fn test_reassembly_large_buffer_released_after_delivery() {
        let mut conn = Connection::server();
        // Two 1 MiB fragments plus one byte: the reassembly buffer grows
        // past Limits::DEFAULT_RETAIN and must be released after delivery.
        let payload = vec![b'a'; Limits::DEFAULT_RETAIN];
        let mut wire = masked(0x2, false, &payload);
        wire.extend(masked(0x0, false, &payload));
        wire.extend(masked(0x0, true, b"z"));
        let mut fed = 0;
        let mut seen = false;
        while !seen {
            fed += conn.feed(&wire[fed..]);
            match conn.poll().unwrap() {
                Event::Binary(b) => {
                    assert_eq!(b.len(), 2 * payload.len() + 1);
                    seen = true;
                }
                Event::NeedInput => {}
                other => panic!("{other:?}"),
            }
        }
        assert!(matches!(conn.poll().unwrap(), Event::NeedInput));
        assert_eq!(conn.reader.msg.capacity(), 0);
    }
}
